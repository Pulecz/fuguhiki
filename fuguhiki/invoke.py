"""The only place fuguhiki starts `claude` (DESIGN 7: D-009, D-031, D-032, D-036, D-037).

One call is one stateless `claude -p` review: the prompt arrives on stdin, the rule pack is the system prompt, and
the answer must match a JSON schema. The process runs from a fresh empty directory with a four-variable environment
and every configuration source turned off, so nothing from the audited tree or from the owner's own Claude setup can
load (measured by S2). The output is judged, not trusted: it must be an event array whose final `result` event
carries structured output billed on the model that was requested, or the unit is an ERROR, never a silent CLEAN
(principle 5). A safeguard-stop notice makes the unit INCONCLUSIVE even when the result says success (D-032, D-037).

The billing path (D-143): the subscription, as always, unless `$XDG_CONFIG_HOME/fuguhiki/billing.toml` says
`billing = "api"` with a `key_file`; then the key goes to `claude` as `ANTHROPIC_API_KEY` in the child environment,
never in an argv (S16).
"""
import dataclasses
import functools
import http.server
import json
import os
import pathlib
import posixpath
import re
import secrets
import shutil
import signal
import subprocess
import tempfile
import threading
import tomllib

from fuguhiki import cleanup

# Verdicts a call can carry upward. Only OK means the answer is usable; the merge step never turns the other two
# into CLEAN (principle 3, 5).
OK = "OK"
INCONCLUSIVE = "INCONCLUSIVE"
ERROR = "ERROR"

# Every configuration source off (D-031). `--bare` would also do it but needs an API key; D-143 allows one for billing
# only and keeps these flags, which C-9 measured on both paths.
ISOLATION_FLAGS = ("--safe-mode", "--setting-sources", "", "--strict-mcp-config", "--disable-slash-commands")

# The environment the child keeps. An inherited CLAUDE_* variable would pull in the parent session's plugins, effort
# level and messaging socket (S2), so only these three pass.
ENV_KEYS = ("HOME", "PATH", "LANG")
# And the one it is given: without it the CLI puts every file into the request that the prompt's text names with an @ (D-246).
NO_ATTACHMENTS = "CLAUDE_CODE_DISABLE_ATTACHMENTS"

# What a call consumed, from the result event's `usage` (D-101). On the subscription the run is bounded by tokens, not
# money; on the API path (D-143) `total_cost_usd` is what the credits pay, as `claude` computes it.
TOKEN_FIELDS = (("input", "input_tokens"), ("cache_read", "cache_read_input_tokens"),
                ("cache_write", "cache_creation_input_tokens"), ("output", "output_tokens"))


@dataclasses.dataclass
class Outcome:
    """The judged result of one call. `answer` is set only when `status` is OK."""

    status: str
    answer: dict | None = None
    reasons: list = dataclasses.field(default_factory=list)
    billed_models: list = dataclasses.field(default_factory=list)
    cost_usd: float | None = None
    notices: list = dataclasses.field(default_factory=list)
    tokens: dict | None = None
    tool_calls: list = dataclasses.field(default_factory=list)   # [name, path or pattern] per tool use, in order
    lines_read: dict = dataclasses.field(default_factory=dict)   # {path: {number: text} of the lines the Read tool returned} (D-231, D-245)
    paths_read: list = dataclasses.field(default_factory=list)   # what Read, Grep and Glob returned something of (D-234)
    stopped: bool = False   # the output tells of a stop by the safeguards, whatever `status` is (D-193, D-250, D-251)
    withheld: int = 0   # findings in a safeguard-stopped call's output: counted, never stored (T-121, D-037)


def usage_tokens(result):
    """The result event's token counts as {input, cache_read, cache_write, output}, or None when it carries no
    `usage` object (D-101). A missing field inside it counts 0."""
    usage = result.get("usage")
    if not isinstance(usage, dict):
        return None
    return {name: int(usage.get(field) or 0) for name, field in TOKEN_FIELDS}


def add_tokens(total, more):
    """Sum two token dicts; None stands for "nothing recorded" and leaves the other side unchanged."""
    if more is None:
        return total
    if total is None:
        return dict(more)
    return {name: total.get(name, 0) + more.get(name, 0) for name, _ in TOKEN_FIELDS}


def new_tokens(tokens):
    """What a call used of its own, cache reads left out: input, cache writes and output; 0 with nothing recorded."""
    return sum((tokens or {}).get(name, 0) for name in ("input", "cache_write", "output"))


def token_line(tokens):
    """One human line for a token dict: input side in total and how much of it was cache, then output (D-101)."""
    if not tokens:
        return "tokens: not recorded"
    read_in = tokens["input"] + tokens["cache_read"] + tokens["cache_write"]
    return (f"tokens: {read_in:,} in ({tokens['cache_read']:,} cache read, {tokens['cache_write']:,} cache write), "
            f"{tokens['output']:,} out")


def is_full_model_id(model):
    """A full id such as `claude-opus-5-5`, not an alias such as `opus` (D-037)."""
    parts = model.split("-")
    return len(parts) >= 3 and parts[0] == "claude" and parts[1].isalpha() and all(p.isdigit() for p in parts[2:])


def argv(model, system_prompt, schema, tools="", claude="claude", add_dirs=()):
    """The command line of one call (D-009, D-031). `tools=""` is the review pass: no tool at all. `add_dirs` are
    directories the file tools may read beside the working directory, which `--safe-mode` confines them to (D-116)."""
    if not is_full_model_id(model):
        raise ValueError(f"model must be a full id such as claude-opus-5-5, not {model!r} (D-037)")
    # --verbose makes `--output-format json` an event array; without it the CLI prints one result object, and only the
    # owner's ~/.claude.json (`verbose: true`) had been supplying it (S7, 2026-10-18).
    return [
        claude, "-p", "--verbose", "--model", model, "--no-session-persistence",
        *ISOLATION_FLAGS, "--tools", tools, *(f"--add-dir={d}" for d in add_dirs),
        "--system-prompt", system_prompt,
        "--output-format", "json", "--json-schema", json.dumps(schema),
    ]


SUBSCRIPTION, API = "subscription", "api"


class BillingError(RuntimeError):
    """`billing.toml` asks for something fuguhiki cannot do: an unknown path or key, or no usable key file."""


@dataclasses.dataclass(frozen=True)
class Billing:
    path: str = SUBSCRIPTION
    key_file: pathlib.Path | None = None   # set only on the API path

    def line(self):
        """What a command prints before its first call (D-143)."""
        if self.path == API:
            return f"billing: API key {self.key_file} (D-143)"
        return "billing: subscription (D-030)"

    def key(self):
        return self.key_file.read_text().strip() if self.path == API else None


def billing_config(environ=None):
    environ = os.environ if environ is None else environ
    base = environ.get("XDG_CONFIG_HOME") or os.path.join(environ.get("HOME") or "", ".config")
    return pathlib.Path(base) / "fuguhiki" / "billing.toml"


def billing(config=None):
    """The billing path (D-143): no `billing.toml`, or one without `billing` (its seeded template as shipped, rule 32),
    means the subscription; `billing = "api"` needs `key_file`, a non-empty file of mode 0600; anything else stops the
    run."""
    config = billing_config() if config is None else pathlib.Path(config)
    if not config.exists():
        return Billing()
    try:
        data = tomllib.loads(config.read_text())
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise BillingError(f"{config}: {exc}") from None
    unknown = sorted(set(data) - {"billing", "key_file"})
    if unknown:
        raise BillingError(f"{config}: unknown key(s) {', '.join(unknown)}")
    path = data.get("billing", SUBSCRIPTION)
    if path == SUBSCRIPTION and "key_file" not in data:
        return Billing()
    if path != API or not isinstance(data.get("key_file"), str):
        raise BillingError(f'{config}: billing must be "{SUBSCRIPTION}", or "{API}" with key_file (D-143)')
    key_file = pathlib.Path(data["key_file"]).expanduser()
    try:
        mode, size = key_file.stat().st_mode & 0o777, key_file.stat().st_size
    except OSError as exc:
        raise BillingError(f"{config}: key_file {key_file}: {exc}") from None
    if mode != 0o600 or not size:
        raise BillingError(f"{config}: key_file {key_file} must be a non-empty file of mode 600, not {mode:o}")
    return Billing(API, key_file)


def child_env(source=None, bill=None):
    """HOME, PATH, LANG and NO_ATTACHMENTS, nothing else (D-031, D-246); LANG falls back to C.UTF-8. On the API path, ANTHROPIC_API_KEY too
    (D-143): in the environment, readable only by the owner, never in an argv."""
    source = os.environ if source is None else source
    for key in ("HOME", "PATH"):
        if not source.get(key):
            raise RuntimeError(f"cannot start claude without {key} in the environment")
    env = {"HOME": source["HOME"], "PATH": source["PATH"], "LANG": source.get("LANG") or "C.UTF-8",
           NO_ATTACHMENTS: "1"}
    if bill is not None and bill.path == API:
        env["ANTHROPIC_API_KEY"] = bill.key()
    return env


def _safeguard_notices(events):
    """`system`/`informational` events (D-037). Any one makes the unit INCONCLUSIVE whatever the result says."""
    return [e.get("content", "") for e in events
            if e.get("type") == "system" and e.get("subtype") == "informational"]


def _stopped(events):
    """D-193: the call's events hold a safeguard notice or a refusal fallback, or its result counts a stop (D-251)."""
    return any(e.get("type") == "result" and bool(e.get("safety_stops")) or e.get("type") == "system" and (
        e.get("subtype") == "model_refusal_fallback"
        or e.get("subtype") == "informational" and "safeguard" in str(e.get("content", "")).lower())
        for e in events)


def tool_calls(events):
    """[tool name, its file path, pattern or path] for every tool use in the event array, in order."""
    calls = []
    for event in events:
        message = event.get("message") if isinstance(event, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        for part in content if isinstance(content, list) else []:
            if isinstance(part, dict) and part.get("type") == "tool_use":
                given = part.get("input") if isinstance(part.get("input"), dict) else {}
                calls.append([part.get("name"), given.get("file_path") or given.get("path") or given.get("pattern")])
    return calls


_NUMBERED = re.compile(r"^ *(\d{1,9})(?:\t|\u2192)(.*)", re.M)
_UNNUMBERED = (".ipynb", ".pdf")   # Read shows these without numbers: one at the start of a line is the file's own


def paths_read(events):
    """The paths of the Read, Grep and Glob calls that returned something, as the model wrote them; a Glob's pattern is
    part of its path (D-234)."""
    asked, got = {}, []
    for event in events:
        message = event.get("message") if isinstance(event, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        for part in content if isinstance(content, list) else []:
            if not isinstance(part, dict):
                continue
            if part.get("type") == "tool_use" and isinstance(part.get("input"), dict):
                given = part["input"]
                pattern = str(given.get("pattern") or "") if part.get("name") == "Glob" else ""
                asked[part.get("id")] = posixpath.join(str(given.get("file_path") or given.get("path") or ""), pattern)
            elif part.get("type") == "tool_result" and asked.get(part.get("tool_use_id")) and not part.get("is_error"):
                got.append(asked[part["tool_use_id"]])
    return got


def lines_read(events):
    """{path: {line number: text}} the Read tool returned: a call that failed returned none, and one that asked for the
    first page returned that page only (D-231). The text goes with it, since a line may come back cut short (D-245)."""
    asked, got = {}, {}
    for event in events:
        message = event.get("message") if isinstance(event, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        for part in content if isinstance(content, list) else []:
            if not isinstance(part, dict):
                continue
            if part.get("type") == "tool_use" and part.get("name") == "Read" and isinstance(part.get("input"), dict):
                path = str(part["input"].get("file_path") or "")
                asked[part.get("id")] = "" if path.lower().endswith(_UNNUMBERED) else path
            elif part.get("type") == "tool_result" and asked.get(part.get("tool_use_id")) and not part.get("is_error"):
                text = part.get("content")
                if isinstance(text, list):
                    text = "\n".join(str(p.get("text") or "") for p in text if isinstance(p, dict))
                got.setdefault(asked[part["tool_use_id"]], {}).update((int(n), line) for n, line in _NUMBERED.findall(str(text or "")))
    return got


KINDS = {"object": dict, "array": list, "string": str, "integer": int, "number": (int, float), "boolean": bool}


def fits(value, schema):
    """Whether a JSON value has the shape of `schema`, for the few words of JSON Schema the prompts here use. Only what is
    `required` is looked at: an odd hint, which nobody has to give, costs no whole answer (D-118)."""
    kind = schema.get("type")
    if kind in KINDS and (not isinstance(value, KINDS[kind]) or isinstance(value, bool) and kind != "boolean"):
        return False
    if "enum" in schema and value not in schema["enum"]:
        return False
    if isinstance(value, list):
        return all(fits(item, schema.get("items", {})) for item in value)
    if isinstance(value, dict):
        parts = schema.get("properties", {})
        return all(k in value and fits(value[k], parts.get(k, {})) for k in schema.get("required", ()))
    return True


def parse(stdout, model, schema=None):
    """Judge one call's stdout against the requested model (D-009, D-031, D-032, D-037).

    ERROR: not JSON, not an event array, no `result` event, the result is an error, no structured output, or the
    billed model is not exactly the one requested. INCONCLUSIVE: an otherwise-valid result that carries a
    safeguard-stop `informational` event or a nonzero `safety_stops` count. OK only otherwise.
    """
    try:
        events = json.loads(stdout)
    except (ValueError, RecursionError):
        return Outcome(ERROR, reasons=["output is not JSON"])
    if not isinstance(events, list):
        return Outcome(ERROR, reasons=[f"output is a {type(events).__name__}, not the expected event array (D-009)"])

    events = [e for e in events if isinstance(e, dict)]
    return dataclasses.replace(_judged(events, model, schema), stopped=_stopped(events))


ODD = re.compile("[\0\ud800-\udfff]")


def cleaned(answer):
    """The answer with no character left that a file name, a program's argument or a hash cannot hold (D-272): a NUL, or
    half of a pair, which JSON can spell. The code under review can ask the model for one. A loop and no recursion, since
    how deep an answer goes is not ours to say."""
    box = [answer]
    todo = [box]
    while todo:
        holder = todo.pop()
        for key, value in list(holder.items() if isinstance(holder, dict) else enumerate(holder)):
            if isinstance(value, str):
                holder[key] = ODD.sub("\ufffd", value)
            elif isinstance(value, (dict, list)):
                todo.append(value)
    return box[0]


def _judged(events, model, schema):
    notices = _safeguard_notices(events)
    calls, lines, paths = tool_calls(events), lines_read(events), paths_read(events)
    results = [e for e in events if e.get("type") == "result"]
    if not results:
        return Outcome(ERROR, reasons=["no result event in the output"], notices=notices, tool_calls=calls)
    result = results[-1]
    billed = sorted((result.get("modelUsage") or {}).keys())
    cost = result.get("total_cost_usd")
    tokens = usage_tokens(result)
    # The result event also counts safeguard stops (S0, S6 both saw 0). A count above 0 means the review was cut
    # short even if no `informational` event was emitted, so it fails safe to INCONCLUSIVE too (T-023, D-037).
    stops = result.get("safety_stops") or 0
    if stops:
        notices = notices + [f"result reports safety_stops: {stops}"]

    reasons = []
    if result.get("is_error"):
        # an API refusal's own text ("API Error: 400 ...") names its cause (S16 run 1); cut short, one line
        said = " ".join(str(result.get("result") or "").split())[:300]
        reasons.append(f"result is_error with subtype {result.get('subtype')!r}" + (f": {said}" if said else ""))
    if billed != [model]:
        reasons.append(f"billed {billed or 'nothing'}, not the requested {model!r} (D-031)")
    answer = cleaned(result.get("structured_output"))
    if answer is None:
        reasons.append("result has no structured_output")
    elif not fits(answer, schema or {}):   # the CLI checks it too; every reader of an answer relies on it (D-240)
        reasons.append("the answer does not have the shape that was asked for")
    if reasons:
        return Outcome(ERROR, reasons=reasons, billed_models=billed, cost_usd=cost, notices=notices, tokens=tokens,
                       tool_calls=calls, lines_read=lines, paths_read=paths)

    if notices:
        # the output is kept out of every store (D-037, D-193), but how many findings it held is said (T-121)
        found = answer.get("findings") if isinstance(answer, dict) else None
        return Outcome(INCONCLUSIVE, reasons=["safeguard stop (D-032, D-037)"], billed_models=billed,
                       cost_usd=cost, notices=notices, tokens=tokens, tool_calls=calls, lines_read=lines, paths_read=paths,
                       withheld=len(found) if isinstance(found, list) else 0)
    return Outcome(OK, answer=answer, billed_models=billed, cost_usd=cost, tokens=tokens, tool_calls=calls,
                   lines_read=lines, paths_read=paths)


def _write_raw(path, text):
    """The raw output, 0600, before anything parses it (principle 5: the record is what came back)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text or "")


def requests_of(start, timeout=60):
    """(bodies, exit code) of what a `claude` sends when its API is a server of this process: no model, no token, and nothing
    leaves the machine. `start(url)` gives the command, its environment, its directory and its prompt."""
    bodies = []

    class Here(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            bodies.append(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace"))
            self.send_error(400)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Here)
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()   # shutdown() waits that long
    try:
        command, env, cwd, prompt = start(f"http://127.0.0.1:{server.server_port}")
        done = subprocess.run(command, input=prompt, env=env, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              encoding="utf-8", timeout=timeout)
        return bodies, done.returncode
    finally:
        server.shutdown()
        server.server_close()


def attaches(claude="claude", timeout=60):
    """Why this `claude` cannot be used, or "" (D-246). The CLI attaches a file that the prompt's text names with an @: any
    file the user can read, inside the audited tree or not, so whoever wrote the audited code would choose what is sent.
    NO_ATTACHMENTS turns that off, and a later CLI may drop the switch without a word. So the installed one is asked, with
    a prompt that names a file four ways and a request that goes to this process."""
    home = tempfile.mkdtemp(prefix="fuguhiki-")
    secret = secrets.token_hex(16)
    try:
        pathlib.Path(home, "witness").write_text(secret + "\n")
        prompt = f"x @{home}/witness\n@~/witness\n * @witness\n@\"{home}/witness\"\n"
        bodies, code = requests_of(lambda url: (
            argv("claude-opus-5-6", "x", {"type": "object"}, claude=claude),
            {**child_env({**os.environ, "HOME": home}), "ANTHROPIC_BASE_URL": url, "ANTHROPIC_API_KEY": "none",
             "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}, home, prompt), timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"cannot ask {claude} whether it attaches the files a prompt names (D-246): {type(exc).__name__}"
    finally:
        cleanup.remove_tree(home)
    if any(secret in body for body in bodies):
        return f"{claude} attaches the files that the audited text names, in spite of {NO_ATTACHMENTS} (D-246)"
    if not any("@~/witness" in body for body in bodies):
        return f"cannot tell whether {claude} attaches the files a prompt names (D-246): it sent no request, exit {code}"
    return ""


guard = functools.lru_cache(attaches)   # once a process for each `claude`; a test of anything else replaces it


def _failed(stdout, model, why):
    """The ERROR of a call that exited nonzero or timed out, still carrying what its stdout records: tokens, tool
    calls, notices and billed models. Without them the call's spend went unrecorded and `review.outside` never saw its
    reads (S19 run 3, journal 0117: two calls with 38 and 18 turns recorded 0 tokens and 0 tool calls)."""
    judged = parse(stdout or "", model)
    said = judged.reasons if (stdout or "").strip() else []
    return dataclasses.replace(judged, status=ERROR, answer=None, reasons=[why, *said])


def run(prompt, model, system_prompt, schema, timeout, claude="claude", tools="", wrap=None, raw_path=None, add_dirs=()):
    """Run one call from a fresh temp cwd and judge it. The cwd is removed afterwards (D-037).

    `tools` names the read-only tools of an own-code review (D-097); `wrap` turns the command into its sandboxed form
    (`sandbox.reviewer_argv`, D-103), which sets its own working directory and environment. `raw_path`, when given,
    receives stdout before it is judged; `add_dirs` go to `argv`. A nonzero exit or a timeout is an ERROR; the child runs in its own session
    so a timeout kills only the process group this call started, never anything matched by name (CLAUDE.md).
    """
    command = argv(model, system_prompt, schema, tools=tools, claude=claude, add_dirs=add_dirs)
    why = guard(claude if wrap is None else shutil.which(claude, path="/usr/bin") or claude)   # the sandbox's PATH
    if why:
        return Outcome(ERROR, reasons=[why])
    if wrap is not None:
        command = wrap(command)
    # A wrapped (sandboxed) call gets its credential inside the sandbox (`sandbox.reviewer_argv`); the key stays out of
    # bwrap's own environment.
    env = child_env(bill=None if wrap is not None else billing())
    cwd = tempfile.mkdtemp(prefix="fuguhiki-")
    try:
        process = subprocess.Popen(
            command, cwd=cwd, env=env, start_new_session=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8",
            errors="replace",   # a call that is stopped can end in the middle of a character
        )
        try:
            stdout, stderr = process.communicate(input=prompt, timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)  # process.pid is the session/group leader (start_new_session)
            stdout, _ = process.communicate()
            if raw_path is not None:
                _write_raw(raw_path, stdout)
            return _failed(stdout, model, f"timed out after {timeout}s")
        if raw_path is not None:
            _write_raw(raw_path, stdout)
        if process.returncode != 0:
            # An API error (the monthly limit, an expired key) exits 1 with an empty stderr; its text is in the result
            # event on stdout, so the reason names the cause (journal 0067).
            tail = (stderr or "").strip().splitlines()[-1:] or [""]
            return _failed(stdout, model, f"claude exited {process.returncode}: {tail[0]}")
        return parse(stdout, model, schema)
    finally:
        cleanup.remove_tree(cwd)
