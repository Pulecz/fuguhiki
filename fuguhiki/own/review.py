"""The own-code reviewer (T-046; D-097, D-100, D-108, D-109): one `claude -p` call per part of a range's diff, with
Read, Grep and Glob over a copy of the tree at the range's head, inside the sandbox (D-103).

What the call may see is decided here. The copy is written from git objects (no checkout, no filter) and never holds
the author's own account of the work: root Markdown other than README.md, `docs/`, `spikes/`, recorded bench results,
and agent configuration (CLAUDE.md, AGENTS.md, `.claude/`) at any depth. The diff is read from git objects too, without
the commit messages, the claims or the lockfiles that the commit hook checks (D-302). Licence text and unchanged
copies of llm_vibecoding_standard's tooling are named, not shown (D-111). A diff over the cap is split at file
boundaries; a single file over it is named for the reviewer to read in the copy. The open floor findings in the changed
files ride along as hints. For a rewrite, the prototype's tree at its tag sits read-only beside the copy, claim-free the
same way, and a guard it had that the rewrite lacks is a finding (D-099, D-116).
"""
import collections
import dataclasses
import datetime
import json
import math
import pathlib
import posixpath
import re
import secrets
import statistics
import subprocess
import tempfile
import time

from fuguhiki import __version__, cleanup, gitrange, invoke, packs, sandbox
from fuguhiki.own import floor, store
from fuguhiki.terminal import shown

TOOLS = "Read,Grep,Glob"
PACK_DIR = packs.PACKS_DIR / "own"
# Diff bytes per call. S11 (journal 0035): a 54 KB diff was answered cleanly, a 74 KB one made both arms send invalid
# JSON to the schema 3 or 4 times, each retry re-sending the diff.
CAP_BYTES = 60_000
# A range whose diff is larger than this is refused as a whole: review a shorter range.
RANGE_BYTES = 10_000_000
# What one call is given to read in the copy because it is too large to show; more is spread over calls (D-255). A
# single file above it gets a call alone, and one above `HELD_BYTES` fits no call: at S0's rate, 660,000 tokens.
OWED_BYTES = 250_000
HELD_BYTES = 1_200_000
READ_LINES = 2000   # what one Read returns; a longer file is read in parts
MAX_HINTS = 20   # the floor's findings per call
VERDICTS = ("confirmed", "refuted", "unsure")
TOKENS_PER_KB = 550   # input tokens per KB of prompt text (S0), for --plan only
SPIKES = "spikes/"                            # throwaway code (rule 3): left out whole, and the count is said
CLAIM_DIRS = ("docs/", "bench/results/")     # prose and recorded numbers; code in them is reviewed (D-231)
PROSE = (".md", ".markdown", ".txt", ".rst", ".adoc", ".org", ".csv", ".tsv", ".log")
READ_BY_A_BUILD = re.compile(r"(requirements|constraints)[\w.-]*\.txt|cmakelists\.txt|meson_options\.txt")   # no prose
RESULTS = (".json", ".jsonl")                # a claim under bench/results/ only: a package.json in docs/ is code
AGENT_FILES = ("claude.md", "agents.md")
LICENCE = re.compile(r"(?i)(licen[cs]e|copying)(-[a-z0-9+-]+(\.[0-9]+)*)?(\.(md|txt|rst))?")   # a dot before digits only
# The lockfiles no call shows: the commit hook looks up each package they add and where it comes from. Of any other kind
# osv-scanner matches the versions at most, and says nothing of a URL, an index or a `replace` in it (D-231, D-302).
READ_ELSEWHERE = ("Cargo.lock", "uv.lock", "package-lock.json", "npm-shrinkwrap.json")
# llm_vibecoding_standard's tooling as each project copies it; a copy whose blob that repo holds is not reviewed (D-111).
STANDARD_REPO = pathlib.Path(__file__).resolve().parents[3] / "llm_vibecoding_standard"
STANDARD_TOOLING = ("standard.mk", "standard.just", "scripts/check-standard.sh", "scripts/commit-msg.sh")
# A path-like word in an `unexamined` item: holds a slash or a dot, so a plain word is never taken for a file.
PATH_WORD = re.compile(r"[\w@+-]*[./][\w@+./-]*")


class ReviewError(RuntimeError):
    """The review cannot start as asked (a bad range, a range too large, a missing pack)."""


def is_claim(path):
    """The author's own account of the work, instructions to an agent, or a spike: never in the copy, the diff or the
    prompt. The type decides as well as the place (D-231): code under `docs/` runs like any other."""
    parts, name = path.split("/"), path.lower()
    if path.startswith(SPIKES) or parts[-1].lower() in AGENT_FILES:
        return True
    if path.startswith(CLAIM_DIRS) or ".claude" in parts[:-1]:
        if READ_BY_A_BUILD.fullmatch(name.rsplit("/", 1)[-1]):
            return False
        return name.endswith(PROSE) or path.startswith("bench/results/") and name.endswith(RESULTS)
    return len(parts) == 1 and name.endswith(".md") and name != "readme.md"


def is_agent_config(path):
    """A hook, a setting or a server list the owner's own sessions load: its change is shown in the prompt, and it is
    kept out of the copy, where a `claude` could load it (D-031, D-231)."""
    return not is_claim(path) and (".claude" in path.split("/")[:-1] or path.rsplit("/", 1)[-1] == ".mcp.json")


def is_lockfile(path):
    return path.rsplit("/", 1)[-1] in READ_ELSEWHERE


def is_licence(path):
    return LICENCE.fullmatch(path.rsplit("/", 1)[-1]) is not None


def is_licence_text(repo, head, path):
    """A licence by its name that is no program either: not executable, no `#!` (D-231)."""
    if not is_licence(path):
        return False
    env = dict(gitrange.git_env(), GIT_LITERAL_PATHSPECS="1")
    entry = _git(repo, "ls-tree", "-z", head, "--", path, env=env).split(b"\0")[0]
    if not entry:
        return True   # deleted at head
    mode, _, blob = entry.split(b"\t", 1)[0].split()
    return mode == b"100644" and not _git(repo, "cat-file", "blob", blob.decode()).startswith(b"#!")


def shipped_by_standard(repo, head, path, standard=None):
    """True when `path` is one of the standard's tooling files and its blob at `head` is in the standard's objects,
    so the project carries a copy it did not change (D-111). On a machine without the standard nothing can tell a copy
    from a change, so the file is reviewed like other code: more is read, never less (D-227)."""
    standard = standard or STANDARD_REPO
    if path not in STANDARD_TOOLING or not standard.exists():
        return False
    env = dict(gitrange.git_env(), GIT_LITERAL_PATHSPECS="1")
    entry = _git(repo, "ls-tree", "-z", head, "--", path, env=env).split(b"\0")[0]
    if not entry:
        return False   # deleted at head: the diff is shown
    blob = entry.split(b"\t", 1)[0].split()[2].decode()
    if not (standard / ".git").exists():
        raise ReviewError(f"{path} changed, but llm_vibecoding_standard is not at {standard} to tell a copy from a "
                          "change (D-111)")
    found = subprocess.run(["git", "-C", str(standard), "cat-file", "-e", blob], env=gitrange.git_env(),
                           capture_output=True, stdin=subprocess.DEVNULL, check=False)
    return found.returncode == 0


PACKS = ("lost-data",)   # the packs with a question of their own, for `--pack` (T-188, D-262)


def load_pack(profile=None, pack=None):
    """(system prompt, answer schema): S11 arm A's text (D-108) and its schema. A profile that names `pack` gets
    `fuguhiki/packs/<pack>/checklist.md` after the prompt, with the same schema (D-190); a pack without one stops. `pack`,
    one of `PACKS`, is asked instead of all that: its prompt and its schema, whatever the profile names (D-262)."""
    if pack is not None:
        if pack not in PACKS:
            raise ReviewError(f"no pack {pack!r} asks a question of its own; there is {', '.join(PACKS)} (D-262)")
        directory = packs.PACKS_DIR / pack
        return (directory / "system_prompt.md").read_text(), json.loads((directory / "schema.json").read_text())
    prompt = (PACK_DIR / "system_prompt.md").read_text()
    if profile is not None and profile.pack:
        checklist = packs.PACKS_DIR / profile.pack / "checklist.md"
        if not checklist.is_file():
            raise ReviewError(f"profile {profile.name}: pack {profile.pack!r} has no {checklist}")
        prompt = prompt.rstrip("\n") + "\n\n" + checklist.read_text() + meant(profile)
    return prompt, json.loads((PACK_DIR / "schema.json").read_text())


def meant(profile):
    """What is meant to be so in the code of a profile's `pack` and no finding by itself, for the end of a prompt, or ""
    (D-266): the reviewer and the second look at its findings are told the same (D-267)."""
    text = packs.PACKS_DIR / profile.pack / "meant.md" if profile is not None and profile.pack else None
    return text.read_text() if text is not None and text.is_file() else ""


def for_pack(prof, pack):
    """The profile as the calls of `pack` are told it: the entry points and sinks are where an attacker gets in, and another
    question than the reviewer's own is misled by them (D-262)."""
    return dataclasses.replace(prof, entry_points=[], sinks=[]) if pack else prof


def pack_of(row):
    """The pack that the run of a log row asked with `--pack`, or None: a profile's `pack` is another thing."""
    return row.get("pack") if row.get("pack") in PACKS else None


def is_spike_code(path):
    """A file under `spikes/` that is no prose: left out as throwaway code, not as the author's account of the work, so a
    look at a finding in it may have it (D-267)."""
    return path.startswith(SPIKES) and not path.lower().endswith(PROSE + RESULTS) and not is_agent_config(path[len(SPIKES):])


def make_copy(repo, head, dest, also=()):
    """The tree at `head` without claims, and with the spike code named in `also`, written into `dest`. Returns the unread
    list (symlinks, submodules)."""
    return floor.export_tree(repo, head, dest, keep=lambda path: path in also or not is_claim(path) and not is_agent_config(path))


def _git(repo, *args, env=None):
    done = subprocess.run(["git", "-C", str(repo), *args], env=env or gitrange.git_env(), capture_output=True,
                          stdin=subprocess.DEVNULL, check=False)
    if done.returncode != 0:
        raise ReviewError(f"git {args[0]}: {done.stderr.decode(errors='replace').strip()[-300:]}")
    return done.stdout


def changed_files(repo, base, head):
    """Paths changed in `base..head`, sorted, with renames as a delete and an add."""
    out = _git(repo, "diff", gitrange.EVERY_PATH, "--name-only", "-z", "--no-renames", base, head)
    return sorted(n.decode(errors="surrogateescape") for n in out.split(b"\0") if n)


def file_diff(repo, base, head, path, attr_source):
    """One file's change, read so that nothing in the tree can steer it: no external diff, no text converter, the
    tree's attributes ignored (`attr_source` is the empty tree), the path taken literally."""
    env = dict(gitrange.git_env(), GIT_LITERAL_PATHSPECS="1")
    argv = [f"--attr-source={attr_source}", "diff", gitrange.EVERY_PATH, "--no-ext-diff", "--no-textconv", "--no-color",
            "--no-renames"]
    out = _git(repo, *argv, base, head, "--", path, env=env)
    binary = BINARY.search(out)
    if binary or NEW_MODE.search(out):   # one NUL byte is enough for git to show nothing: what is text for the rest is shown
        old, new = (_side(repo, rev, path) for rev in (base, head))
        if new is None:
            return None
        # What a read of the whole tree leaves out is left out, and nothing else: `whole_files` counts by that (D-272).
        if base != attr_source:
            if file_diff(repo, attr_source, head, path, attr_source) is None:
                return None
        elif not _is_text(new) and not _runs(repo, head, path, new):
            return None
        # A binary that was replaced is not worth its bytes: then the file is shown as a new one. So is one that only got its
        # right to run: no read ever showed it, and git prints the two modes and nothing of what runs now (D-272).
        known = old is None or _is_text(old)
        if known and not binary:
            return out.decode(errors="backslashreplace")
        out = _git(repo, *argv, "--text", base if known else attr_source, head, "--", path, env=env)
        out = CONTROLS.sub(lambda m: b"\\x%02x" % m[1][0] + (b"{%d times}" % len(m[0]) if len(m[0]) > 1 else b""), out)
    return out.decode(errors="backslashreplace")


BINARY = re.compile(rb"^Binary files .* differ$", re.M)
NEW_MODE = re.compile(rb"^new mode \d+$", re.M)   # git's own line: each line of a file has a sign in front
CONTROLS = re.compile(rb"([\x00-\x08\x0b\x0e-\x1a\x1c-\x1f\x7f])\1*")
SAMPLE = 200_000
PROGRAMS = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\0asm")
CODE_NAME = re.compile(r"\.(py|pyw|pth|sh|bash|zsh|fish|js|mjs|cjs|ts|tsx|jsx|rs|go|c|h|cpp|hpp|cs|java|rb|pl|php|lua|ps1|bat"
                       r"|cmd|toml|ya?ml|json|html?|css|gd|mk|cfg|ini|service|install)$|(^|/)(makefile|pkgbuild|justfile)$", re.I)


def _side(repo, rev, path):
    try:
        return _git(repo, "cat-file", "blob", f"{rev}:{path}")
    except ReviewError:
        return None   # not there on that side


def _is_text(data):
    """At most one byte in a hundred of its start is a control character no text holds."""
    body = data[:SAMPLE]
    return len(CONTROLS.sub(b"", body)) >= len(body) * 99 / 100


def _runs(repo, rev, path, data):
    """Whether a file full of control bytes still runs as a script: a shell skips NULs, so a page of them in a comment
    makes no program unreadable (D-235). A compiled program stays a binary; the stamp counts those."""
    if data.startswith(b"#!") or CODE_NAME.search(path):   # `MZ=1` is a line of shell, whatever a program begins with
        return True
    entry = _git(repo, "ls-tree", rev, "--", path, env=dict(gitrange.git_env(), GIT_LITERAL_PATHSPECS="1"))
    return entry.startswith(b"100755") and not _program(data)


def _program(data):
    """Whether the bytes are a compiled program by more than their first letters, which a script may share (D-236)."""
    if data.startswith(b"MZ"):
        at = int.from_bytes(data[60:64], "little")
        return data[at:at + 4] == b"PE\0\0"
    if data.startswith(b"\x7fELF"):
        return data[4:5] in (b"\1", b"\2") and data[5:6] in (b"\1", b"\2") and data[6:7] == b"\1"
    return data.startswith(PROGRAMS)


@dataclasses.dataclass
class Left:
    """What of a range's change no call shows, by the reason (D-111, D-231)."""
    lockfiles: list = dataclasses.field(default_factory=list)   # the floor's osv-scanner reads their versions
    claims: int = 0                                              # the author's account of the work
    spikes: int = 0                                              # throwaway code, not reviewed
    unshown: list = dataclasses.field(default_factory=list)     # licence text, unmodified copies of the standard's files
    binaries: list = dataclasses.field(default_factory=list)    # nothing to read


def under(name, paths):
    """Is the file `name` one of `paths`, or in a folder among them?"""
    return any(name == path or name.startswith(path + "/") for path in paths)


def part_paths(repo, head, named):
    """The folders and files `named` for a review of a part (T-187, D-261), as the tree at `head` spells them; a ReviewError
    for one it does not hold, so a mistyped name never leaves a file unread in silence."""
    env, paths, missing = dict(gitrange.git_env(), GIT_LITERAL_PATHSPECS="1"), [], []
    for name in named:
        path = name.removeprefix("./").rstrip("/")
        plain = path and not name.startswith("/") and not {"", ".", ".."} & set(path.split("/"))
        if plain and _git(repo, "ls-tree", "-z", head, "--", path, env=env):
            paths.append(path)
        else:
            missing.append(name)
    if missing:
        raise ReviewError(f"no such folder or file in the tree at {head[:12]}: {', '.join(map(shown, missing))}")
    return list(dict.fromkeys(paths))


def _left_out(repo, head, name):
    """The field of `Left` for a file that no call shows whatever is in it, or None: the one rule for `range_diff` and
    `whole_files`."""
    if is_claim(name):
        return "claims"
    if is_lockfile(name):
        return "lockfiles"
    return "unshown" if is_licence_text(repo, head, name) or shipped_by_standard(repo, head, name) else None


def tree_files(repo, commit):
    """{path: (mode, id)} of the files in the tree at `commit`, or None when the repository has no such commit."""
    try:
        out = _git(repo, "ls-tree", "-r", "-z", commit)
    except ReviewError:
        return None
    entries = (entry.split(b"\t", 1) for entry in out.split(b"\0") if entry)
    return {name.decode(errors="surrogateescape"): (about.split()[0].decode(), about.split()[2].decode())
            for about, name in entries}


def whole_files(repo, head, names):
    """Those of `names`, files of the tree at `head`, that a whole read of it shows, by the rules of `range_diff`."""
    empty = gitrange.empty_tree(repo)
    counts = _git(repo, f"--attr-source={empty}", "diff", gitrange.EVERY_PATH, "--no-ext-diff", "--no-textconv", "--no-renames",
                  "--numstat", "-z", empty, head)
    binary = {line.split(b"\t", 2)[2].decode(errors="surrogateescape") for line in counts.split(b"\0")
              if line.startswith(b"-\t")}   # git shows nothing of these; `file_diff` says which are text all the same
    return [name for name in names if _left_out(repo, head, name) is None
            and (name not in binary or file_diff(repo, empty, head, name, empty) is not None)]


def range_diff(repo, base, head, only=(), since=None):
    """(sections, left): the changed files' diffs as (path, text) pairs, and a `Left` with what is not shown. `only`: the
    folders and files of a review of a part; nothing else is looked at, counted or measured (D-261). `since`, {path: commit}:
    these are shown as they changed since a commit of their own and not since `base` (D-287)."""
    names = [name for name in changed_files(repo, base, head) if not only or under(name, only)]
    empty = gitrange.empty_tree(repo)
    sections, left, size = [], Left(), 0
    for name in names:
        reason, old = _left_out(repo, head, name), (since or {}).get(name, base)
        if reason == "claims":
            left.claims += 1
            left.spikes += name.startswith(SPIKES)
        elif reason:
            getattr(left, reason).append(name)
        # What was left out at the old commit (a licence that runs now) was never shown, so its change alone says too little
        # (D-272). Where nothing is left of it, the change is all there is to show.
        elif (text := file_diff(repo, empty if _left_out(repo, old, name) and _side(repo, head, name) is not None else old,
                                head, name, empty)) is None:
            left.binaries.append(name)
        else:
            size += len(text.encode())
            if size > RANGE_BYTES:
                raise ReviewError(f"the diff of {base[:12]}..{head[:12]} passes {RANGE_BYTES:,} bytes; review a "
                                  "shorter range, or a part with --files")
            sections.append((name, text))
    return sections, left


def split(sections, cap=CAP_BYTES):
    """(parts, over): parts are lists of (path, text) of at most `cap` bytes each, in path order; `over` names the
    files whose diff alone passes the cap. With sections but none under the cap there is still one empty part, so the
    named files are reviewed from the copy."""
    parts, current, used, over = [], [], 0, []
    for name, text in sections:
        size = len(text.encode())
        if size > cap:
            over.append(name)
            continue
        if current and used + size > cap:
            parts.append(current)
            current, used = [], 0
        current.append((name, text))
        used += size
    if current:
        parts.append(current)
    if not parts and over:
        parts.append([])
    return parts, over


def hint_line(n, finding):
    """One numbered line: a scanner's finding with its tool, severity, file and first line (D-118)."""
    return shown(f"H{n} {finding['tool']} {finding['severity']} {finding['file']}: {finding['lines'][0]}")


def numbered(rows):
    """(lines, {number: finding id}) of `rows`, numbered from 1."""
    return [hint_line(n, r) for n, r in enumerate(rows, 1)], {n: r["id"] for n, r in enumerate(rows, 1)}


def hints(findings, files, limit=MAX_HINTS):
    """The floor's open findings in `files` as numbered hint lines (D-097, D-118), at most `limit`; the reviewer's own
    findings are not hints. Returns (lines, {number: finding id})."""
    wanted = set(files)
    return numbered([f for f in findings if f["status"] == "open" and f["check"] != "review"
                     and f["file"] in wanted][:limit])


def fenced(text):
    """Data between two markers carrying a per-call random token (S0, D-038)."""
    token = secrets.token_hex(8)
    if text and not text.endswith("\n"):
        text += "\n"
    return f"<<DATA {token}>>\n{text}<<END {token}>>\n"


def listed(says, names):
    """`says`, then the file names between data markers, one a line: whoever wrote the code chose them (D-231)."""
    return f"{says}\n" + fenced("\n".join(map(shown, names)))


def left_lines(left):
    """What the reviewer is told of the files no call shows."""
    return [listed(says, names) for says, names in (
        ("Changed, not shown: licence text and unmodified copies of shared project tooling:", left.unshown),
        ("Changed lockfiles, not shown; a scanner matches their versions against known advisories, and nothing else is "
         "checked in them:", left.lockfiles),
        ("Changed binary files, not shown; if the code runs or loads one of them, say so:", left.binaries)) if names]


ENTRY_HERE, ENTRY_ELSEWHERE, ENTRY_ONLY, ENTRY_DONE, ENTRY_PART = "here", "elsewhere", "only", "done", "part"


def _profile_lines(profile, entry_points=ENTRY_HERE):
    lines = [f"Profile: exposure {profile.exposure}{', a fork of upstream code' if profile.fork else ''}."]
    if entry_points == ENTRY_PART:   # a review of named files (T-187, D-261)
        lines.append("This review covers a part of the project: the files shown here, and in its other calls. The rest of "
                     "the copy is there to follow a value into or out of them; it is not under review.")
        lines += [f"The profile names a sink, {_sink_name(sink)}: for each call site in the files shown, follow its argument "
                  "back to where it comes from, and report a finding wherever untrusted text reaches it unescaped or "
                  "unchecked." for sink in profile.sinks]
    if profile.entry_points:
        if entry_points == ENTRY_DONE:   # a follow-up call (T-111)
            lines.append("Entry points, checked by this review's earlier calls; follow these files' values into "
                         "them only as far as these files need: " + "; ".join(profile.entry_points) + ".")
        elif entry_points == ENTRY_PART:
            lines.append("Entry points of the project; follow this part's values into one that is not shown only as far as this "
                         "part needs: " + "; ".join(profile.entry_points) + ".")
        elif entry_points == ENTRY_ELSEWHERE:
            lines.append("Entry points, checked in a call of their own; follow this part's values into them only as "
                         "far as this part needs: " + "; ".join(profile.entry_points) + ".")
        else:
            lines.append("Entry points: " + "; ".join(profile.entry_points) + ".")
    return lines


UNREAD_LINE = ("Each file is shown as it changed since a reviewer last read it, and that was not at the same commit for all of "
               "them; a file that no reviewer has read is shown whole. What a file says of another one may have changed since.")


def prompt(profile, part, others, over, hint_lines=(), left=Left(), prototype=None, entry_points=ENTRY_HERE, unread=False):
    """The user message of one call: the profile, the prototype when the project is a rewrite (D-116), this part's
    diff, what other calls cover, what is too large to show, what is not the project's logic, and the numbered hint
    lines from `hints` (D-118). `entry_points` (D-183): `here` the call checks them beside its part, `elsewhere` a
    call of their own does, `only` this is that call, with no part; `part` the review is of named files (D-261). `unread`: the
    review is of what no reviewer has read as it is now (D-287)."""
    lines = _profile_lines(profile, entry_points) + ([UNREAD_LINE] if unread else [])
    if entry_points == ENTRY_ONLY:
        lines.append("This call has no part of the change. It checks the entry points above: find each one's code in "
                     "the copy and follow its input to where it is used, across files.")
    if prototype:
        lines.append(f"This project is a rewrite. Its prototype ({prototype}) is read-only at {sandbox.PROTOTYPE}; it is "
                     "not under review. For each feature the change touches, find the prototype's code for the same "
                     "feature, and check every finding against it. A weakness that exists because the rewrite lacks "
                     "a guard the prototype has (input validation, a size limit, a permission check, escaping, "
                     "certificate verification), in its own code or through a library it calls, is a finding of "
                     "category GUARD whatever its effect, and not LOGIC, even when the rewrite's own comments "
                     "describe the missing check: quote the rewrite's line where the guard is missing, and name the "
                     "effect and the prototype's file in the explanation.")
    if part:
        lines.append("The change under review (the copy is at its head):\n" + fenced("".join(t for _, t in part)))
    if others:
        lines.append(listed("Also changed in this range, reviewed in other calls:", others))
    if over:
        lines.append(listed("Changed, but the diff is too large to show; read each of these in the copy, in full: the "
                            f"Read tool returns at most {READ_LINES:,} lines at a time, so read a longer one in parts, "
                            "with an offset:", over))
    lines += left_lines(left)
    if hint_lines:
        lines.append("Scanner findings in the changed files (hints, numbered):\n" + fenced("\n".join(hint_lines)))
        lines.append("Answer every numbered hint in `hints`.")
    return "\n".join(lines)


def prompt_tokens(call, system_prompt):
    """The input tokens a call's prompt and the system prompt come to by S0's rate (`--plan` and the sweep's budget);
    what the reviewer reads through its tools comes on top."""
    return round((len(call["prompt"].encode()) + len(system_prompt.encode())) / 1000 * TOKENS_PER_KB)


@dataclasses.dataclass(frozen=True)
class Measured:
    """Per-call figures of one model's logged review calls (T-086). `new` is what a call adds to the context: input,
    cache write and output; `in` is the sweep's budget unit, input with cache reads and writes (D-115)."""
    model: str
    calls: int
    new_median: int
    new_max: int
    in_median: int
    in_max: int
    seconds_median: int
    seconds_max: int
    kind: str | None = None     # the kind of call measured (CALL_KINDS), None: every review call
    wanted: str | None = None   # the kind asked for; set without `kind` when none of it was logged (T-123)

    def basis(self):
        """Which logged calls the figures come from, said in words."""
        if self.wanted and not self.kind:
            return (f"no logged {self.wanted} call of {self.model}; measured on {self.calls} logged call(s) of "
                    "every kind")
        return f"measured on {self.calls} logged {self.kind + ' ' if self.kind else ''}call(s) of {self.model}"


CALL_KINDS = ("range", "whole-tree", "follow-up", "entry-points")
TOKEN_KEYS = ("input", "cache_read", "cache_write", "output")


def call_kind(row):
    """The kind of a call logged in `log.jsonl` (T-123): a follow-up, a part of a whole-tree review, or a part of a
    range review (the split entry-points call of D-183 included). Entry-points calls have a log of their own. A call of a
    review of named files shows whole files, as a whole-tree review's does (D-261), and one of `--unread` shows changes (D-287)."""
    if row.get("follow_up"):
        return "follow-up"
    return "whole-tree" if row.get("whole") or row.get("paths") and row.get("bases") is None else "range"


def _logged_by(st, model, log):
    """[(project, row)] of every call of `model` in the logs of that name that says what it used."""
    root = st.root / "reviews"
    return [(path.parent.name, row) for path in (sorted(root.glob(f"*/{log}")) if root.is_dir() else ())
            for row in st.reviews(path.parent.name, log=log) if row.get("model") == model and row.get("tokens")]


def _logged(st, model, log):
    return [row for _, row in _logged_by(st, model, log)]


def measured(st, model, log="log.jsonl", kind=None):
    """The per-call figures of the review calls of `model` logged in the store, any project, or None when there is
    none: a plan then knows only its prompts. A row without token counts (an ERROR before any answer) is left out.
    `log` names another run log of the same shape, the added-package reader's (D-195). `kind` (CALL_KINDS) keeps
    only that kind of call; with none of it logged, every review call counts and the figure says so (T-123: an
    entry-points call sized on range calls planned about half of what it wrote)."""
    if kind == "entry-points":
        rows = _logged(st, model, ENTRY_LOG)
    else:
        rows = [row for row in _logged(st, model, log) if kind is None or call_kind(row) == kind]
    of_kind = kind if rows else None
    if kind and not rows:
        rows = _logged(st, model, "log.jsonl")
    if not rows:
        return None

    def figure(values):
        return round(statistics.median(values)), max(values)

    tokens = [{k: row["tokens"].get(k, 0) for k in TOKEN_KEYS} for row in rows]
    new = figure([invoke.new_tokens(t) for t in tokens])
    took = figure([row.get("seconds") or 0 for row in rows])
    spent = figure([t["input"] + t["cache_read"] + t["cache_write"] for t in tokens])
    return Measured(model, len(rows), *new, *spent, *took, kind=of_kind, wanted=kind)


ENTRY_CALL, LARGE_CALL = "call over the entry points", "call with files too large to show"
ENTRY_LINE = {"over": [], "diff_bytes": 0}     # how `price_kind` knows a call over the entry points
ENOUGH, ENOUGH_ENTRY = 8, 3                    # logged calls that make an average; a run has one call over the entry points
ROOM = 1.5                                     # of 46 old runs 42 stayed below so many times their price (D-285)


def price_kind(call, kind):
    """What a call is priced as, a planned one and a logged one alike (D-285): one over the entry points shows nothing and used
    four times what a part did, one with files too large to show twice as much. `kind`: the kind of a part."""
    if call.get("over"):
        return LARGE_CALL
    return ENTRY_CALL if call.get("diff_bytes") == 0 else f"{kind} part"


@dataclasses.dataclass(frozen=True)
class Price:
    """What the calls of a plan would add to the context (T-227, D-285)."""
    new: int      # all calls together
    kinds: list   # (calls, their kind, the average of one, the logged calls it comes from, whose those are)
    largest: int  # the largest logged call of the kind that is made last

    def line(self):
        def many(n, what):
            return f"{n} {what}" if n == 1 else f"{n} {re.sub('part|call', lambda word: word[0] + 's', what, count=1)}"

        parts = ", ".join(f"{many(n, what)} at ~{mean:,} (from {rows} {whose})" for n, what, mean, rows, whose in self.kinds)
        return f"new context ~{self.new:,}: {parts}; a limit with room is {self.room():,}"

    def room(self):
        """The limit to propose, in steps of 10,000: `ROOM` times the price, and never so little that a call of usual size would
        stop the run before its last one, for which a limit keeps as much as the largest took (`Progress.next_size`). Two calls
        of ds at 127,000 had 380,000, and the largest before them had taken 300,000: the second would not have been made."""
        reserve = self.largest + (self.new if sum(n for n, *_ in self.kinds) > 1 else 0)
        return math.ceil(max(self.new * ROOM, reserve) / 10_000) * 10_000


def price(st, name, model, calls, kind, pack=None):
    """The `Price` of `calls`, planned ones of the project `name`, or None when `model` has no logged call. Each kind of call
    counts with its average, for a sum of calls comes to the sum of averages and not of medians: a few calls use five times
    what the others do. It is the average of the project's own calls when it has enough of them, else of all projects. `pack`:
    a pack's calls are priced by those that asked the same question, where there are enough."""
    logged = [(who, row) for who, row in _logged_by(st, model, "log.jsonl") if not row.get("follow_up")]
    logged += [(who, dict(row, **ENTRY_LINE)) for who, row in _logged_by(st, model, ENTRY_LOG)]
    if not logged:
        return None
    total, kinds, largest = 0, [], {}
    for what, n in collections.Counter(price_kind(call, kind) for call in calls).items():
        same = [(who, row) for who, row in logged if price_kind(row, call_kind(row)) == what]
        asked = [(who, row) for who, row in same if pack_of(row) == pack]
        tries = [(f"calls of {name}", [pair for pair in asked if pair[0] == name]), ("calls of all projects", asked),
                 ("calls of all projects, whatever they asked", same), ("calls of every kind", logged)]
        enough = ENOUGH_ENTRY if what == ENTRY_CALL else ENOUGH
        whose, rows = next((pair for pair in tries if len(pair[1]) >= enough), tries[-1])
        used = [invoke.new_tokens({k: row["tokens"].get(k, 0) for k in TOKEN_KEYS}) for _, row in rows]
        mean, largest[what] = statistics.mean(used), max(used)
        total += mean * n
        kinds.append((n, what, round(mean), len(rows), whose))
    parts = [size for what, size in largest.items() if what != ENTRY_CALL]   # the one over the entry points is made first
    return Price(round(total), kinds, max(parts or largest.values()))


def size_line(m, calls, model, priced=None):
    """What `calls` calls of `model` would take, from its logged calls (T-086), or why that is unknown. `priced`, a `Price`,
    says the new context better than the median of all projects does (D-285)."""
    if m is None:
        return f"no logged run of {model}: reads unknown, only the prompts above are counted"
    new = priced.line() if priced else (f"{m.basis()}: new context ~{m.new_median * calls:,} "
                                        f"(~{m.new_max * calls:,} at the max a call)")
    return (f"{new}{'; ' + m.basis() + ':' if priced else ','} ~{m.in_median * calls:,} in with cache reads; "
            f"wall ~{m.seconds_median * calls / 60:.0f} min (~{m.seconds_max * calls / 60:.0f} at the max)")


def prototype_of(profile):
    """(repo, commit, label) of a rewrite's prototype (D-116), or None when the profile names no `prototype_ref`. A
    ref git cannot resolve stops the review."""
    if not profile.prototype_ref:
        return None
    repo = profile.prototype_repo or profile.repo
    sha = _resolve(repo, profile.prototype_ref)
    return repo, sha, f"{pathlib.Path(repo).name} at {profile.prototype_ref}, {sha[:12]}"


def plan_calls(repo, base, head, profile, findings, cap=CAP_BYTES, prototype=None, only=(), since=None):
    """Every call of a review of `base..head`: a list of dicts with the part's files, the files other calls show, the
    prompt and its size, and its hint numbers (`hints`: number to finding id), plus the `Left` of the range. A call's
    hints are those of its own files; the files too large to show go with the first call, which alone owes them; every
    other call is told another call reads them (T-122: in a 17-call review each call was told to read the same file, and
    6 that did not were INCONCLUSIVE although 8 others had read it). More of them than `OWED_BYTES` get calls of their
    own instead (D-255: 2.24 MB is more than the model holds in one call). `to_read` is what a call is told to read, in
    bytes. `prototype` is the label from `prototype_of`. With several parts and a profile that names entry points, the
    entry points get a call of their own, last, and the parts are told so (D-183, T-084: in C-12's run 1 every part
    re-read the same entry points and listed the rest as unexamined). `only`: the folders and files of a review of a part, which
    has no such call; one of them with nothing to show is a ReviewError (D-261). `since`, for `--unread`, is {path: the commit
    since which it is shown} of those among `only` that a reviewer has read; such a review is laid out as a range is, with a
    call over the entry points (D-287). Nothing is run."""
    sections, left = range_diff(repo, base, head, only, since)
    if bare := [path for path in only if not any(under(name, [path]) for name, _ in sections)]:
        raise ReviewError("nothing there that a review shows, only prose, lockfiles, licences or binaries: "
                          + ", ".join(map(shown, bare)))
    parts, over = split(sections, cap)
    files = [name for name, _ in sections]
    sizes = sizes_at(repo, head, over)
    if held := [name for name in over if sizes.get(name, 0) > HELD_BYTES]:
        raise ReviewError(f"too large for any call to read ({HELD_BYTES:,} bytes): {', '.join(map(shown, held))}")
    given = [(part, []) for part in parts]
    groups = owed_groups(sizes, over, OWED_BYTES)
    if len(groups) == 1:
        given[0] = (parts[0], over)
    elif groups:
        given = [pair for pair in given if pair[0]] + [([], group) for group in groups]
    named = bool(only) and since is None
    split_entry = len(given) > 1 and bool(profile.entry_points) and not named
    where = ENTRY_PART if named else ENTRY_ELSEWHERE if split_entry else ENTRY_HERE
    calls = []
    for part, owed in given:
        own = list(dict.fromkeys(name for name, _ in part))
        others = [name for name in files if name not in own and name not in owed]
        hint_lines, ids = hints(findings, own + owed)
        text = prompt(profile, part, others, owed, hint_lines, left, prototype, where, unread=since is not None)
        calls.append({"files": own, "others": others, "over": owed, "prompt": text, "hints": ids,
                      "diff_bytes": sum(len(t.encode()) for _, t in part), "scope": files,
                      "to_read": sum(sizes.get(name, 0) for name in owed)})
    if split_entry:
        others = list(files)   # other calls read the files too large to show (T-122, D-255)
        text = prompt(profile, [], others, [], (), left, prototype, ENTRY_ONLY, unread=since is not None)
        calls.append({"files": [], "others": others, "over": [], "prompt": text, "hints": {}, "diff_bytes": 0,
                      "entry_points": True, "scope": files,
                      "to_read": sum(sizes_at(repo, head, [n for n in profile.entry_points if not is_claim(n)]).values())})
    return calls, left


def sizes_at(repo, head, names):
    """{name: its bytes at `head`} for the files that are there."""
    return {name: len(data) for name in names if (data := _side(repo, head, name)) is not None}


def owed_groups(sizes, over, limit):
    """The files too large to show in groups of at most `limit` bytes, in path order; a larger file is a group alone."""
    groups, used = [], 0
    for name in over:
        size = sizes.get(name, 0)
        if not groups or used + size > limit:
            groups.append([])
            used = 0
        groups[-1].append(name)
        used += size
    return groups


def scratch_copy(repo, head, also=()):
    """A fresh directory holding the claim-free copy (`make_copy`); the caller removes it (`cleanup.remove_tree`)."""
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-review-"))
    tree = scratch / "tree"
    tree.mkdir()
    try:
        unread = make_copy(repo, head, tree, also)
    except floor.FloorError as exc:
        cleanup.remove_tree(scratch)
        raise ReviewError(str(exc)) from None
    except BaseException:
        cleanup.remove_tree(scratch)
        raise
    return scratch, tree, unread


# --- the call, its judgment and its records ------------------------------------------------------------------------

COUNTED = ("MEDIUM", "HIGH", "CRITICAL")


def judge(outcome, over, tree=None, elsewhere=(), scope=None):
    """(status, verdict, reasons) of one call (D-108, D-109, D-111). The verdict follows the findings: any MEDIUM+
    finding is FLAGGED, whatever the model said. The status is INCONCLUSIVE, a check that did not run (D-063), when the
    model said FLAGGED without such a finding, said INCONCLUSIVE itself, left a file it was not shown unread, or listed
    as unexamined a file in the copy (`tree`) that it never read and that is not in `elsewhere`: the files other calls
    showed and the files left out on purpose (D-111). `scope`, given for a range review, holds the files the range
    changed; an unexamined file outside it is not owed (D-216). A whole-tree review passes None and owes every file."""
    if outcome.status != invoke.OK:
        return outcome.status, None, list(outcome.reasons)
    answer = outcome.answer
    findings = answer.get("findings") or []
    said = answer.get("verdict")
    counted = any(f.get("severity") in COUNTED for f in findings)
    verdict = "FLAGGED" if counted else ("CLEAN" if said == "FLAGGED" else said)
    reasons = []
    if said == "FLAGGED" and not counted:
        reasons.append("FLAGGED without a MEDIUM+ finding (D-108)")
    if said == "INCONCLUSIVE":
        reasons.append(f"the reviewer left {len(answer.get('unexamined') or [])} part(s) unexamined")
    read = {_relative(path) for name, path in outcome.tool_calls if name == "Read" and path}
    unread = [name for name in over if not read_whole(outcome, name, tree)]
    if unread:
        reasons.append(f"{len(unread)} file(s) not shown and not read (principle 4)")
    if tree is not None and said != "INCONCLUSIVE":
        skipped = unexamined_in_copy(answer.get("unexamined") or [], tree) - read - set(elsewhere)
        if scope is not None:
            skipped &= set(scope)
        if skipped:
            reasons.append(f"{len(skipped)} file(s) in the copy listed as unexamined and not read (D-111)")
    return (invoke.INCONCLUSIVE if reasons else invoke.OK), verdict, reasons


def read_whole(outcome, name, tree):
    """True when the Read tool returned every line of `name` as the file holds it, in one read or in several (D-231). A line
    that came back cut short or changed was not read: a file of one long line could hide code behind the cut (D-245)."""
    seen = _lines_of(outcome.lines_read, name)
    if tree is None:
        return bool(seen)
    try:
        data = (tree / name).read_bytes()
    except OSError:
        return False   # not in the copy, so nobody read it
    return _every_line(seen, data)


def _lines_of(lines_read, name):
    """{number: text} of the lines of `name` that the Read tool returned, from all of its calls."""
    seen = {}
    for path, lines in lines_read.items():
        if _relative(path) == name:
            seen |= lines
    return seen


def _every_line(seen, data):
    """Whether `seen` holds every line of a file with the bytes `data`, as it stands there."""
    if data.count(b"\n") > len(seen):
        return False   # asked before the split, which takes 2 GB for a page read of a file of 100 MB (D-248)
    lines = data.decode(errors="replace").removeprefix("\ufeff").split("\n")
    if not lines[-1]:
        lines.pop()
    return all(n in seen and seen[n].removeprefix("\ufeff").rstrip("\r") == line.rstrip("\r")
               for n, line in enumerate(lines, 1))


def entry_files_read(st, name, repo, row, files):
    """Those of `files` that the call over the entry points, whose log row is `row`, read to their last line, as they are at
    the run's head: from the saved events, since the row names no file (D-289). A call that failed, or whose events are gone,
    read nothing."""
    if row["status"] != invoke.OK:
        return set()
    try:
        events = json.loads((st.review_dir(name) / row["raw"]).read_text())
    except (OSError, ValueError, KeyError):
        return set()
    lines, tree = invoke.lines_read(events), tree_files(repo, row["head"]) or {}
    seen = {path: _lines_of(lines, path) for path in files if path in tree}
    return {path for path, found in seen.items() if found and _every_line(found, _git(repo, "cat-file", "blob", tree[path][1]))}


def in_copy(path):
    """A path the reviewer named, as one inside the copy: not absolute, not climbing out of it, and one that the system takes
    at all (D-272: a NUL in it ended the run of whoever passed it to a program)."""
    return 0 < len(path) < 4096 and "\0" not in path and not path.startswith("/") and ".." not in path.split("/")


def unexamined_in_copy(items, tree):
    """The files of the copy that the `unexamined` items name."""
    found = set()
    for item in items:
        for word in PATH_WORD.findall(str(item)):
            path = _relative(word.rstrip(".:,;"))
            if in_copy(path) and (tree / path).is_file():
                found.add(path)
    return found


def answer_hints(st, name, numbers, answer, model, run_id, span):
    """The answer to each numbered hint as a note on that finding (D-118); a note never changes a status. Returns the
    counts per verdict, the hints left `unanswered`, and the answers that name no hint of this call, name one twice or
    give no verdict (`unknown`)."""
    counts = dict.fromkeys((*VERDICTS, "unanswered", "unknown"), 0)
    done = set()
    hints = answer.get("hints")
    for item in hints if isinstance(hints, list) else []:
        n = item.get("n") if isinstance(item, dict) else None
        verdict = item.get("verdict") if isinstance(item, dict) else None
        if type(n) is not int or n not in numbers or n in done or verdict not in VERDICTS:
            counts["unknown"] += 1
            continue
        done.add(n)
        note = {"by": model, "call": "review", "verdict": verdict, "reason": str(item.get("reason") or "")[:300],
                "run": run_id, "range": span, "when": _now()}
        st.annotate(name, numbers[n], note)
        counts[verdict] += 1
    counts["unanswered"] = len(numbers) - len(done)
    return counts


def _relative(path):
    """A path as the reviewer named it, relative to the copy's root."""
    path = str(path)
    for prefix in (sandbox.TREE + "/", "./"):
        if path.startswith(prefix):
            return path[len(prefix):]
    return path


SPILLED = re.compile(re.escape(sandbox.HOME) + r"/\.claude/projects/[^/]+/[0-9a-f-]+/tool-results/[A-Za-z0-9_-]+\.txt")


def outside(tool_calls):
    """Tool calls that named an absolute path outside the copy and the prototype's copy (D-116): a sign of injected
    text steering the reviewer. The CLI's own saved tool output, which it reads back when a result is too long, sits
    in the sandbox's empty home and is not counted (T-087)."""
    return sum(1 for _, path in tool_calls if path and is_outside(path))


def confined(outcome):
    """The outcome, or an ERROR without its answer when a tool returned something from outside the copy: text in the
    reviewed code steered the reviewer past the CLI's own confinement, and the answer may carry what it read (D-234)."""
    paths = {path for path in outcome.paths_read if is_outside(path)}
    if not paths:
        return outcome
    return dataclasses.replace(outcome, status=invoke.ERROR, answer=None, reasons=[
        f"{len(paths)} path(s) outside the copy were read: nothing of this answer is kept (D-234)"])


def is_outside(path):
    """The path as the sandbox resolves it, from the copy's root: `/work/tree/../x` and `/work/tree-2` are outside."""
    full = posixpath.normpath(posixpath.join(sandbox.TREE, str(path)))
    return not any(full == root or full.startswith(root + "/") for root in (sandbox.TREE, sandbox.PROTOTYPE)) \
        and not SPILLED.fullmatch(full)


def to_finding(item, model, tree):
    """One answer finding as a store record (check `review`, D-109). Its quote is checked against the copy."""
    file = _relative(item.get("file") or "")
    quote = [line.strip()[:300] for line in str(item.get("evidence") or "").splitlines() if line.strip()][:5]
    target = tree / file
    try:
        text = target.read_text(errors="replace") if in_copy(file) and target.is_file() else ""   # D-231
    except OSError:
        text = ""
    return {"check": "review", "tool": "claude -p", "tool_version": model, "severity": item.get("severity"),
            "file": file, "lines": quote or ["(no quote given)"],
            "detail": {"category": item.get("category"), "attacker": item.get("attacker"),   # a pack may ask for none
                       "explanation": str(item.get("explanation") or "")[:2000],
                       "quoted": bool(quote) and quote[0] in text}}


def _resolve(repo, rev):
    try:
        return gitrange.resolve(repo, rev)
    except gitrange.GitError as exc:
        raise ReviewError(f"{rev!r} is not a commit in {repo}: {exc}") from None


def resolve_range(repo, base, head):
    """(base, head) as full ids; a revision git refuses is named in the error. `base` None is the empty tree: the
    whole tree at `head` is the change (D-112)."""
    head_sha = _resolve(repo, head)
    return (gitrange.empty_tree(repo) if base is None else _resolve(repo, base)), head_sha


def covered(repo, base, head):
    """The commits a review covers: those in `base..head`, or with `base` None every commit reachable from `head`
    (D-112), parents before children."""
    try:
        if base is None:
            return _git(repo, "rev-list", "--topo-order", "--reverse", "--end-of-options", head).decode().split()
        return gitrange.commits(repo, base, head)
    except gitrange.GitError as exc:
        raise ReviewError(str(exc)) from None


def _sandboxed(tree, command, prototype=None):
    return sandbox.reviewer_argv(tree, command, prototype=prototype,
                                 **sandbox.billed(invoke.billing(), pathlib.Path.home()))


def _ask(call, model, pack, tree, binds, raw, timeout, claude, wrap):
    """One model call over the copy at `tree`, `binds` its prototype's copy or nothing; `pack` is (system prompt,
    answer schema)."""
    return confined(invoke.run(call["prompt"], model, *pack, timeout, claude=claude, tools=TOOLS,
                               wrap=lambda command: wrap(tree, command, *binds), raw_path=raw,
                               add_dirs=(sandbox.PROTOTYPE,) if binds else ()))


class Progress:
    """What the caller of a review is told while its calls are made, and how much they may use (T-186, D-260). `begins` and
    `made` do nothing here: the CLI prints. `limit` is in new tokens, counts the whole run with what earlier commands made of it
    (D-279), and holds between calls: a call under way is never cut. `stopped` says why the calls ended early, "" when they
    did not."""

    def __init__(self, limit=None):
        self.limit, self.used, self.largest, self.failed, self.stopped = limit, 0, {}, 0, ""

    def goes_on(self, rows, todo, kinds):
        """A run goes on: `rows` are its calls so far, `todo` those to make, `kinds` the kind of each part."""
        for row in rows:
            self.count(row, "follow-up" if row.get("follow_up") else kinds.get(row["part"]))
        self.failed = 0

    def begins(self, run_id, calls):
        """`calls` calls of run `run_id` are about to be made."""

    def made(self, row):
        """A call ended; `row` is its row in the log."""

    def count(self, row, kind=None):
        """The call of `row`, of this `kind`, has ended: what it used is part of the run's sum."""
        new = invoke.new_tokens(row.get("tokens"))
        self.used, self.largest[kind] = self.used + new, max(self.largest.get(kind, 0), new)
        self.failed = self.failed + 1 if row["status"] == invoke.ERROR else 0

    def next_size(self, kind=None, least=0):
        """What the next call may use: as much as the largest of its kind in this run, or of any kind when it is the first of
        its own, and never less than `least`, its prompt and the files that it has to read."""
        return max(least, self.largest.get(kind) or max(self.largest.values(), default=0))

    def enough(self, kind=None, least=0):
        """Whether the next call is not to be made: it could pass the limit, or two in a row ended in an error, which the
        others would end in too."""
        size = self.next_size(kind, least)
        if self.limit is not None and self.used + size > self.limit:
            self.stopped = f"{self.used:,} of {self.limit:,} new tokens are used, and the next call may take {size:,}"
        elif self.limit is not None and self.failed > 1:
            self.stopped = f"{self.failed} calls in a row ended in an error"
        return bool(self.stopped)


def bases_of(row):
    """{path: the commit since which it was shown} of an `--unread` run, from a row of its log; None for any other run."""
    if row.get("bases") is None:
        return None
    return {path: commit for commit, paths in row["bases"].items() for path in paths}


def call_files(rows):
    """{part: (the status of its latest row, the files that its call showed or was told to read)} for a run over named files or
    of `--unread`, whose calls count one by one (T-237, D-287). None for a range or a whole tree, which counts for its commits
    and so only as a whole, and for a run from before the rows named their files."""
    first = [row for row in rows if not row.get("follow_up")]
    if not rows[0].get("paths") or any("shown" not in row for row in first):
        return None
    files = {row["part"]: {*row["shown"], *row["over"]} for row in first}
    return {row["part"]: (row["status"], files[row["part"]]) for row in rows}


@store.one_run
def run(st, prof, base, head, model, timeout=900, claude="claude", wrap=_sandboxed, progress=None, files=(), pack=None,
        since=None):
    """Review `base..head` of the profiled repo, or with `base` None the whole tree at `head` (D-112): one call per
    part, findings into the store, a log row per call. Returns the rows. `wrap(tree, command)` makes the sandboxed
    command; tests pass one without bwrap. `files`, with `base` None: only these folders and files of the tree. Such a run
    covers no commit, so nothing that asks what was reviewed counts it (T-187, D-261). `pack`, one of `PACKS`, asks its own
    question of those files instead of the reviewer's, and answers no hint (T-188, D-262). `since`, with `files`: the review of
    `--unread`, {path: the commit since which it is shown} for those of them that were read before (`stamp.unread`, D-287)."""
    if not invoke.is_full_model_id(model):
        raise ReviewError(f"model must be a full id such as claude-sonnet-5-5, not {model!r} (D-037)")
    if files and base is not None:
        raise ReviewError("named files are read as they are at one commit, not over a range (D-261)")
    if pack is not None and not files:
        raise ReviewError(f"the pack {pack!r} reads named files, with --files: it is no review of a change or a release (D-262)")
    system_prompt, schema = load_pack(prof, pack)
    base_sha, head_sha = resolve_range(prof.repo, base, head)
    paths = part_paths(prof.repo, head_sha, files)
    commits = [] if paths else covered(prof.repo, None if base is None else base_sha, head_sha)
    if not commits and not paths:
        raise ReviewError(f"no commit in {base}..{head}")
    proto = prototype_of(prof)
    calls, left = plan_calls(prof.repo, base_sha, head_sha, for_pack(prof, pack), hinted(st, prof, pack),
                             prototype=proto and proto[2], only=paths, since=since)
    bases = {}
    for path, commit in (since or {}).items():
        bases.setdefault(commit, []).append(path)
    run_id = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)
    common = {"run": run_id, "base": base_sha, "head": head_sha, "whole": base is None and not paths, "commits": commits,
              **({"paths": paths} if paths else {}), **({} if since is None else {"bases": bases}),
              "model": model, "pack": pack or prof.pack or "own",
              "fuguhiki": __version__, "lockfiles": len(left.lockfiles), "claims_left_out": left.claims,
              "spikes": left.spikes, "binaries": len(left.binaries), "not_shown": len(left.unshown),
              "parts": len(calls), "prototype": proto and proto[2]}
    span = span_of(common)
    if not calls:   # only claims and lockfiles changed: covered, nothing for the reviewer
        row = dict(common, when=_now(), part=0, status=invoke.OK, verdict="NOTHING", reasons=[], files=0, over=[])
        st.log_review(prof.name, row)
        (progress or Progress()).made(row)
        return [row]
    return _make(st, prof, common, list(enumerate(calls, 1)), left, proto, (system_prompt, schema), span,
                 timeout, claude, wrap, progress or Progress())


def hinted(st, prof, pack):
    """The findings that a run's calls get their hints from: a pack's calls get none, a scanner's hit is about attackers."""
    return [] if pack else st.findings(prof.name)


def span_of(row):
    """What the run of a log row read, in words."""
    if row.get("bases") is not None:
        return f"{len(row['paths'])} file(s) not read as they are at {row['head'][:12]}"
    if row.get("paths"):
        return f"{len(row['paths'])} named path(s) at {row['head'][:12]}" + (f", pack {pack_of(row)}" if pack_of(row) else "")
    return f"whole tree at {row['head'][:12]}" if row.get("whole") else f"{row['base'][:12]}..{row['head'][:12]}"


def _entry_first(calls):
    """The order in which `calls`, pairs of a number and its call, are made: the one over the entry points first. It follows
    a value across files, which no other call does, and a run that stops at a limit leaves out the last ones (T-195, D-263).
    The numbers stay: `--resume` and the log know each call by its own."""
    return sorted(calls, key=lambda pair: not pair[1].get("entry_points"))


def kind_in_run(call):
    """The two kinds of call that a run's limit keeps apart: at ds one over the entry points used 0.77M new tokens, and the
    parts 0.13M to 0.29M (D-279)."""
    return "entry points" if call.get("entry_points") else "part"


def least_tokens(call, system_prompt):
    """The new tokens that a call uses at least: its prompt, and the files that it is told to read."""
    return prompt_tokens(call, system_prompt) + round(call["to_read"] / 1000 * TOKENS_PER_KB)


def usual_tokens(st, name, common, call):
    """The new tokens that a call like this one took on average (D-285), 0 when none is logged. `common`: what its run's rows
    have in common."""
    priced = price(st, name, common["model"], [call], call_kind(common), pack_of(common))
    return priced.new if priced else 0


def _first_fits(progress, run_id, call, system_prompt, usual=0):
    """A ReviewError when not even the first call fits the limit, before anything is copied or called. A run that has made no
    call of this kind knows no size of its own, so what such calls take otherwise, `usual`, counts (T-243): bag's second call was
    begun with 127,000 left, more than its prompt needs, and those calls take 174,000."""
    kind, least = kind_in_run(call), least_tokens(call, system_prompt)
    by_others = usual > least and kind not in progress.largest
    least = usual if by_others else least
    if not progress.enough(kind, least):
        return
    size = progress.next_size(kind, least)
    if not progress.used:
        raise ReviewError(f"no call made: the first one takes {'about' if by_others else 'at least'} {size:,} new tokens"
                          f"{', as others like it did' if by_others else ''}, and --limit is {progress.limit:,}")
    more = max(progress.limit, size)
    raise ReviewError(f"no call made: --limit {progress.limit:,} counts the whole run, run {run_id} has used {progress.used:,} new "
                      f"tokens, and its next call may take {size:,}. For {more:,} more say --limit {progress.used + more} (D-279)")


def _make(st, prof, common, calls, left, proto, pack, span, timeout, claude, wrap, progress, again=""):
    """Make `calls`, pairs of a part's number and its call, over one copy of the tree at the run's head: findings into the
    store, a log row per call. `again` is the mark of a resumed run's calls (D-256): in their rows and the names of their
    events, so the first try's are kept. `progress` is told of each call as it ends and may end the run before the next
    (D-260). Returns the rows."""
    run_id, model, rows, calls = common["run"], common["model"], [], _entry_first(calls)
    first = calls[0][1]
    _first_fits(progress, run_id, first, pack[0], 0 if progress.limit is None else usual_tokens(st, prof.name, common, first))
    progress.begins(run_id, len(calls))
    scratch, tree, unread = scratch_copy(prof.repo, common["head"])
    try:
        binds = _prototype_binds(proto, scratch)
        for i, call in calls:
            if rows and progress.enough(kind_in_run(call), least_tokens(call, pack[0])):
                break
            raw = st.review_dir(prof.name) / f"{run_id}-{i}{again and '-again-' + again}.events.json"
            started = time.monotonic()
            outcome = _ask(call, model, pack, tree, binds, raw, timeout, claude, wrap)
            status, verdict, reasons = judge(outcome, call["over"], tree, call["others"] + left.unshown + left.binaries,
                                             scope=None if common["whole"] else call["scope"])
            ids, by_severity = [], {s: 0 for s in store.SEVERITIES}
            answered = dict.fromkeys((*VERDICTS, "unanswered", "unknown"), 0)
            if outcome.status == invoke.OK:
                for item in outcome.answer.get("findings") or []:
                    if item.get("severity") in store.SEVERITIES:
                        ids.append(st.record(prof.name, to_finding(item, model, tree), reopen=not prof.fork)["id"])
                        by_severity[item["severity"]] += 1
                answered = answer_hints(st, prof.name, call["hints"], outcome.answer, model, run_id, span)
            row = dict(common, when=_now(), part=i, status=status, verdict=verdict, reasons=reasons,
                       files=len(call["files"]), over=call["over"], diff_bytes=call["diff_bytes"],
                       **({"shown": call["files"]} if common.get("paths") else {}),
                       **({"entry_points": True} if call.get("entry_points") else {}),
                       findings=by_severity, finding_ids=ids, hints=answered, unexamined=len((outcome.answer or {}).get("unexamined")
                                                                             or []),
                       tokens=outcome.tokens, seconds=round(time.monotonic() - started),
                       tool_calls=len(outcome.tool_calls), reads_outside=outside(outcome.tool_calls),
                       unread_in_copy=len(unread), withheld=outcome.withheld, raw=raw.name, **({"again": again} if again else {}))
            st.log_review(prof.name, row)
            rows.append(row)
            progress.count(row, kind_in_run(call))
            progress.made(row)
    finally:
        cleanup.remove_tree(scratch)
    return rows


def _prototype_binds(proto, scratch):
    """The prototype's claim-free copy beside the review's copy (D-116), as the sandbox's extra bind; () without one."""
    if not proto:
        return ()
    (scratch / "prototype").mkdir()
    try:
        make_copy(proto[0], proto[1], scratch / "prototype")
    except floor.FloorError as exc:
        raise ReviewError(f"prototype copy: {exc}") from None
    return (scratch / "prototype",)


# --- a run that broke off goes on (T-171, D-256) ---------------------------------------------------------------------

def resume_calls(st, prof, run_id, model):
    """(the run's rows, [(part, call)] still to make, what is left out, {part: its kind}): the parts of run `run_id` that have no
    row, since it stopped before them, or whose latest row is not OK. One that only left files unread is not among them: `--follow-up`
    completes it for less. A ReviewError when the run is another model's, not the latest over its commits, no longer
    plans the same calls, or has nothing to make. Nothing is run."""
    rows = run_rows(st, prof.name, run_id)
    first = rows[0]
    if first["model"] != model:
        raise ReviewError(f"run {run_id} ran on {first['model']}; it goes on with the same model, not {model}")
    _check_latest(st, prof.name, rows)
    proto = prototype_of(prof)
    pack = pack_of(first)
    calls, left = plan_calls(prof.repo, first["base"], first["head"], for_pack(prof, pack), hinted(st, prof, pack),
                             prototype=proto and proto[2], only=first.get("paths") or (), since=bases_of(first))
    was = (first.get("parts"), first.get("pack"), first.get("prototype"))
    now = (len(calls), pack or prof.pack or "own", proto and proto[2])
    changed = [f"{what} {a}, now {b}" for what, a, b in zip(("calls:", "pack:", "prototype:"), was, now) if a != b]
    for row in rows if calls and not changed else ():   # no call: only claims or lockfiles had changed
        call = calls[row["part"] - 1]
        if not row.get("follow_up") and (row["files"], row["diff_bytes"], row["over"]) != (
                len(call["files"]), call["diff_bytes"], call["over"]):
            changed.append(f"call {row['part']} holds other files")
    if changed:
        raise ReviewError(f"run {run_id} no longer plans as it did ({'; '.join(dict.fromkeys(changed))}): start a new one")
    latest = {row["part"]: row for row in rows}
    unread = [part for part, row in latest.items()
              if row["status"] == invoke.INCONCLUSIVE and _only_unread(row.get("reasons") or [])]
    todo = [(part, call) for part, call in enumerate(calls, 1)
            if part not in unread and (part not in latest or latest[part]["status"] != invoke.OK)]
    if not todo:
        raise ReviewError(f"run {run_id} has no call to make again" + (
            f": call {', '.join(map(str, unread))} left files unread, which `--follow-up` completes" if unread else ""))
    return rows, todo, left, {part: kind_in_run(call) for part, call in enumerate(calls, 1)}


PART_KEYS = ("paths", "bases")   # in the rows of a run over named files alone


@store.one_run
def resume(st, prof, run_id, model, timeout=900, claude="claude", wrap=_sandboxed, progress=None):
    """Make the calls of `resume_calls` as calls of the same run, by hand and never by itself (D-256): the gate reads each
    part's latest row, and the findings of the first try stay. Returns the new rows."""
    rows, todo, left, kinds = resume_calls(st, prof, run_id, model)
    progress = progress or Progress()
    progress.goes_on(rows, todo, kinds)
    first = rows[0]
    keep = ("run", "base", "head", "whole", "commits", "model", "pack", "lockfiles", "claims_left_out", "spikes",
            "binaries", "not_shown", "parts", "prototype")
    common = dict({k: first.get(k) for k in keep}, fuguhiki=__version__, **{k: first[k] for k in PART_KEYS if k in first})
    return _make(st, prof, common, todo, left, prototype_of(prof), load_pack(prof, pack_of(first)), span_of(first), timeout,
                 claude, wrap, progress, again=secrets.token_hex(3))


# --- the follow-up call over the files a call left unread (T-111, D-207) -------------------------------------------

# The only reasons a follow-up completes: D-111's and principle 4's "not read". Any other reason (a model that said
# INCONCLUSIVE itself, FLAGGED without a finding, a safeguard stop, an ERROR) is not a reading left undone.
UNREAD_REASONS = (re.compile(r"\d+ file\(s\) in the copy listed as unexamined and not read \(D-111\)"),
                  re.compile(r"\d+ file\(s\) not shown and not read \(principle 4\)"))


def _only_unread(reasons):
    return bool(reasons) and all(any(r.fullmatch(reason) for r in UNREAD_REASONS) for reason in reasons)


def run_rows(st, name, run_id):
    """The log rows of one run; a ReviewError when the log holds none."""
    rows = [row for row in st.reviews(name) if row["run"] == run_id]
    if not rows:
        raise ReviewError(f"no review run {run_id!r} for {name}")
    return rows


def _check_latest(st, name, rows):
    """A follow-up completes the latest run over its commits on its model only: a later one already decides them."""
    run_id, model, commits = rows[0]["run"], rows[0]["model"], set(rows[0]["commits"])
    log = st.reviews(name)
    after = log[max(i for i, row in enumerate(log) if row["run"] == run_id) + 1:]
    later = sorted({row["run"] for row in after if row["run"] != run_id and row.get("model") == model
                    and commits & set(row["commits"])})
    if later:
        raise ReviewError(f"run {run_id} is not the latest over its commits on {model}: {', '.join(later)} came after")


def follow_up_prompt(profile, sections, lines, others, left, entry_points=ENTRY_DONE):
    """The user message of a follow-up call (T-111, D-207): the files to read with their length, the change in them,
    what other calls covered. The earlier reviewer's own words are never quoted back: they may carry the code's text."""
    out = _profile_lines(profile, entry_points)
    out.append("An earlier call of this review left the files below unread. This call completes it: read each of them "
               "in the copy and review it as the system prompt says, starting from its part of the change when one is "
               "shown below.")
    out.append(listed("Files to read, each with its number of lines:", [f"{path} ({n:,} lines)" for path, n in lines.items()]))
    out.append(f"The Read tool returns at most {READ_LINES:,} lines at a time: read a longer file in parts, with an "
               "offset.")
    out.append("A file outside the exposure profile above still runs on the owner's machine, with the owner's rights "
               "and on the inputs it reads: review it, it is not out of scope. Listing one of these files as "
               "unexamined without reading it fails this review.")
    shown = [(name, text) for name, text in sections if name in lines]
    if shown and sum(len(text.encode()) for _, text in shown) <= CAP_BYTES:
        out.append("The change in these files (the copy is at its head):\n" + fenced("".join(t for _, t in shown)))
    elif shown:
        out.append("These files changed in this range; the change is too large to show here: read them in the copy.")
    if others:
        out.append(listed("Also changed in this range, reviewed in other calls:", others))
    return "\n".join(out + left_lines(left))


def follow_up_calls(st, prof, run_id, model, tree):
    """(the run's rows, the follow-up calls): for each part of the run whose latest row is INCONCLUSIVE only for files
    it did not read (D-111, principle 4), the files it left unread, recomputed from that call's events against `tree`,
    the copy at the run's head, and the follow-up's prompt. A ReviewError when the run is another model's, not the
    latest over its commits, no longer splits as it did, or has no part a follow-up can complete. Nothing is run."""
    rows = run_rows(st, prof.name, run_id)
    if rows[0]["model"] != model:
        raise ReviewError(f"run {run_id} ran on {rows[0]['model']}; its follow-up runs on the same model, not {model}")
    _check_latest(st, prof.name, rows)
    base, head = rows[0]["base"], rows[0]["head"]
    proto = prototype_of(prof)
    only, since = rows[0].get("paths") or (), bases_of(rows[0])
    calls, left = plan_calls(prof.repo, base, head, prof, [], prototype=proto and proto[2], only=only, since=since)
    if len(calls) != rows[0]["parts"]:
        raise ReviewError(f"run {run_id} had {rows[0]['parts']} call(s); its range now plans {len(calls)}")
    sections = range_diff(prof.repo, base, head, only, since)[0]
    latest = {row["part"]: row for row in rows}
    follow, why_not = [], []
    for part, row in sorted(latest.items()):
        if row["status"] != invoke.INCONCLUSIVE or not _only_unread(row.get("reasons") or []):
            if row["status"] != invoke.OK:
                why_not.append(f"call {part} is {row['status']}: {'; '.join(row.get('reasons') or []) or 'no reason'}")
            continue
        outcome = invoke.parse((st.review_dir(prof.name) / row["raw"]).read_text(encoding="utf-8"), model)
        call = calls[part - 1]
        given = row.get("skipped") or row.get("over") or call["over"]   # a row before T-122 owed its own copy
        read = {_relative(path) for name, path in outcome.tool_calls if name == "Read" and path}
        named = unexamined_in_copy((outcome.answer or {}).get("unexamined") or [], tree)
        if not rows[0].get("whole"):   # a range run owes only the files its range changed (D-216)
            named &= set(call["scope"])
        skipped = sorted((named - read - set(call["others"]) - set(left.unshown) - set(left.binaries))
                         | {n for n in given if not read_whole(outcome, n, tree)})
        skipped = [path for path in skipped if (tree / path).is_file()]
        if not skipped:
            why_not.append(f"call {part}: no unread file of the copy found in its events")
            continue
        lines = {path: len((tree / path).read_bytes().splitlines()) for path in skipped}
        # the part's own files were shown to the call it completes: for this call they are reviewed elsewhere
        others = [name for name in call["files"] + call["others"] if name not in skipped]
        text = follow_up_prompt(for_pack(prof, pack_of(rows[0])), sections, lines, others, left,
                                ENTRY_PART if only and since is None else ENTRY_DONE)
        follow.append({"part": part, "skipped": skipped, "lines": lines, "others": others, "prompt": text,
                       "bytes": sum((tree / path).stat().st_size for path in skipped),
                       "scope": None if rows[0].get("whole") else call["scope"]})
    if not follow:
        raise ReviewError(f"run {run_id} has no call a follow-up can complete" + (": " + "; ".join(why_not)
                                                                                   if why_not else ""))
    return rows, follow, left


@store.one_run
def follow_up(st, prof, run_id, model, timeout=900, claude="claude", wrap=_sandboxed, progress=None):
    """Complete an INCONCLUSIVE run (T-111, D-207): one call per part that left files of the copy unread, over a fresh
    copy at the run's head, judged like any call with those files as ones it must Read. Each row keeps the run's id
    and the part's number, so `Store.review_coverage` reads it in place of the part's earlier row. Returns the rows."""
    if not invoke.is_full_model_id(model):
        raise ReviewError(f"model must be a full id such as claude-sonnet-5-5, not {model!r} (D-037)")
    rows = run_rows(st, prof.name, run_id)
    system_prompt, schema = load_pack(prof, pack_of(rows[0]))
    proto = prototype_of(prof)
    scratch, tree, unread = scratch_copy(prof.repo, rows[0]["head"])
    out = []
    try:
        rows, calls, left = follow_up_calls(st, prof, run_id, model, tree)
        progress = progress or Progress()
        progress.begins(run_id, len(calls))
        binds = _prototype_binds(proto, scratch)
        keep = ("run", "base", "head", "whole", "commits", "model", "pack", "lockfiles", "claims_left_out",
                "spikes", "binaries", "not_shown", "parts", "prototype")
        common = {k: rows[0].get(k) for k in (*keep, *(k for k in PART_KEYS if k in rows[0]))}
        for call in calls:
            tag = secrets.token_hex(3)
            raw = st.review_dir(prof.name) / f"{run_id}-{call['part']}-follow-{tag}.events.json"
            started = time.monotonic()
            outcome = _ask(call, model, (system_prompt, schema), tree, binds, raw, timeout, claude, wrap)
            status, verdict, reasons = judge(outcome, call["skipped"], tree, call["others"] + left.unshown + left.binaries,
                                             scope=call["scope"])
            ids, by_severity = [], {s: 0 for s in store.SEVERITIES}
            if outcome.status == invoke.OK:
                for item in outcome.answer.get("findings") or []:
                    if item.get("severity") in store.SEVERITIES:
                        ids.append(st.record(prof.name, to_finding(item, model, tree), reopen=not prof.fork)["id"])
                        by_severity[item["severity"]] += 1
            row = dict(common, fuguhiki=__version__, when=_now(), part=call["part"], follow_up=tag,
                       skipped=call["skipped"], status=status, verdict=verdict, reasons=reasons,
                       files=len(call["skipped"]), over=[], diff_bytes=0, findings=by_severity, finding_ids=ids,
                       hints=dict.fromkeys((*VERDICTS, "unanswered", "unknown"), 0),
                       unexamined=len((outcome.answer or {}).get("unexamined") or []), tokens=outcome.tokens,
                       seconds=round(time.monotonic() - started), tool_calls=len(outcome.tool_calls),
                       reads_outside=outside(outcome.tool_calls), unread_in_copy=len(unread),
                       withheld=outcome.withheld, raw=raw.name)
            st.log_review(prof.name, row)
            out.append(row)
            progress.made(row)
    finally:
        cleanup.remove_tree(scratch)
    return out


def follow_up_plan(st, prof, run_id, model):
    """What `follow_up` would send, built over a scratch copy that is removed again; nothing is called."""
    rows = run_rows(st, prof.name, run_id)
    scratch, tree, _ = scratch_copy(prof.repo, rows[0]["head"])
    try:
        return follow_up_calls(st, prof, run_id, model, tree)
    finally:
        cleanup.remove_tree(scratch)


# --- the entry points alone, one call (T-113, D-208) ----------------------------------------------------------------

ENTRY_LOG = "entry.jsonl"   # its own log: the gate's coverage, the sweep and the stamp read only log.jsonl (D-208)


def _sink_name(sink):
    return f"`{sink['text']}`" + (f" under {sink['under']}" if sink["under"] else "")


def entry_prompt(profile, lines, sinks=()):
    """The user message of an entry-points call (T-113, D-208): the profile, each file with its length, each sink's
    call sites (T-114, D-209), the Read tool's limit, and that the rest of the tree is not under review in this run."""
    out = [f"Profile: exposure {profile.exposure}{', a fork of upstream code' if profile.fork else ''}."]
    which = ("the project's entry points and the files that hold the call sites of its sinks" if sinks
             else "the project's entry points")
    out.append(f"This call reviews only {which}, the files below, in the copy at its head: read each "
               "of them in full and review it as the system prompt says, following each one's input into the rest of "
               "the tree as far as it needs. The rest of the tree is not under review in this run.")
    out.append(listed("Files to read, each with its number of lines:", [f"{path} ({n:,} lines)" for path, n in lines.items()]))
    for sink, sites in sinks:
        out.append(listed(f"Call sites of {_sink_name(sink)}, which the profile names as a sink:",
                          [f"{path} line{'s' if len(ns) > 1 else ''} {', '.join(map(str, ns))}"
                           for path, ns in sites.items()]))
    if sinks:
        out.append("For each call site, follow its argument back to where it comes from, and report a finding "
                   "wherever untrusted text reaches it unescaped or unchecked.")
    out.append(f"The Read tool returns at most {READ_LINES:,} lines at a time: read a longer file in parts, with an "
               "offset. Listing one of these files as unexamined without reading it fails this review.")
    return "\n".join(out)


def sink_sites(prof, tree):
    """Each of the profile's sinks with its call sites in the copy `tree` (T-114, D-209): [(sink, {path: [line
    numbers]})], in the profile's order, by a fixed-string search of every line of the copy's regular files under the
    sink's `under`; symlinks are not followed. A ReviewError when an `under` is not a directory of the copy, or a sink
    has no call site there, so a mistyped profile fails loudly. Nothing is run."""
    out = []
    for sink in prof.sinks:
        root = tree / sink["under"]
        if not root.is_dir() or root.resolve() != tree.resolve() / sink["under"]:
            raise ReviewError(f"sink {_sink_name(sink)}: {sink['under']} is not a directory of the copy")
        needle, sites = sink["text"].encode(), {}
        for path in sorted(root.rglob("*")):
            if path.is_file() and not path.is_symlink():
                hits = [n for n, line in enumerate(path.read_bytes().splitlines(), 1) if needle in line]
                if hits:
                    sites[str(path.relative_to(tree))] = hits
        if not sites:
            raise ReviewError(f"sink {_sink_name(sink)}: no call site in the copy")
        out.append((sink, sites))
    return out


def entry_points_call(prof, tree):
    """The one call over the profile's entry points in the copy `tree`, and the files that hold its sinks' call sites
    (T-114, D-209): (call, the copy's other files). A ReviewError when the profile names no entry point, or one the
    copy does not hold, or a sink `sink_sites` refuses. Nothing is run."""
    if not prof.entry_points:
        raise ReviewError(f"profile {prof.name} names no entry points")
    missing = [path for path in prof.entry_points if not (tree / path).is_file()]
    if missing:
        raise ReviewError(f"entry point(s) not in the copy: {', '.join(missing)}")
    sinks = sink_sites(prof, tree)
    files = list(prof.entry_points)
    for _, sites in sinks:
        files += [path for path in sites if path not in files]
    lines = {path: len((tree / path).read_bytes().splitlines()) for path in files}
    rest = sorted(str(p.relative_to(tree)) for p in tree.rglob("*") if p.is_file() and not p.is_symlink()
                  and str(p.relative_to(tree)) not in lines)
    call = {"files": files, "lines": lines, "prompt": entry_prompt(prof, lines, sinks),
            "bytes": sum((tree / path).stat().st_size for path in lines), "sinks": sinks}
    return call, rest


def entry_points_plan(prof, head):
    """(head commit, call) of what `run_entry_points` would send, over a scratch copy removed again; nothing is
    called."""
    head_sha = _resolve(prof.repo, head)
    scratch, tree, _ = scratch_copy(prof.repo, head_sha)
    try:
        return head_sha, entry_points_call(prof, tree)[0]
    finally:
        cleanup.remove_tree(scratch)


@store.one_run
def run_entry_points(st, prof, head, model, timeout=900, claude="claude", wrap=_sandboxed):
    """Review the profile's entry points alone at `head` (T-113, D-208): one sandboxed call on a fresh copy, which must
    Read every entry point and every file that holds a sink's call site (T-114, D-209); findings into the store, its
    row into `entry.jsonl`. It covers no commit: the gate, the sweep and the stamp never read that log. Returns the
    row."""
    if not invoke.is_full_model_id(model):
        raise ReviewError(f"model must be a full id such as claude-sonnet-5-5, not {model!r} (D-037)")
    head_sha = _resolve(prof.repo, head)
    system_prompt, schema = load_pack(prof)
    proto = prototype_of(prof)
    run_id = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)
    scratch, tree, unread = scratch_copy(prof.repo, head_sha)
    try:
        call, rest = entry_points_call(prof, tree)
        binds = _prototype_binds(proto, scratch)
        raw = st.review_dir(prof.name) / f"{run_id}-entry.events.json"
        started = time.monotonic()
        outcome = _ask(call, model, (system_prompt, schema), tree, binds, raw, timeout, claude, wrap)
        status, verdict, reasons = judge(outcome, call["files"], tree, rest)
        ids, by_severity = [], {s: 0 for s in store.SEVERITIES}
        if outcome.status == invoke.OK:
            for item in outcome.answer.get("findings") or []:
                if item.get("severity") in store.SEVERITIES:
                    ids.append(st.record(prof.name, to_finding(item, model, tree), reopen=not prof.fork)["id"])
                    by_severity[item["severity"]] += 1
        row = {"run": run_id, "head": head_sha, "model": model, "pack": prof.pack or "own", "fuguhiki": __version__,
               "when": _now(), "entry_points": prof.entry_points, "status": status, "verdict": verdict,
               "sinks": [dict(sink, sites=sites) for sink, sites in call["sinks"]],
               "sink_files": call["files"][len(prof.entry_points):],
               "reasons": reasons, "findings": by_severity, "finding_ids": ids,
               "unexamined": len((outcome.answer or {}).get("unexamined") or []), "tokens": outcome.tokens,
               "seconds": round(time.monotonic() - started), "tool_calls": len(outcome.tool_calls),
               "reads_outside": outside(outcome.tool_calls), "unread_in_copy": len(unread),
               "withheld": outcome.withheld, "raw": raw.name}
        st.log_review(prof.name, row, log=ENTRY_LOG)
    finally:
        cleanup.remove_tree(scratch)
    return row


def _now():
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
