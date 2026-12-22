"""Fuzzing by hand (T-032; D-064, D-121..D-123; S12 PASS): a project's own cargo-fuzz targets, built and run in the
sandbox, a crash recorded as a finding with its reproducer in the private store.

The targets are the project's: its `fuzz/` directory, committed with `fuzz/Cargo.lock`, and the profile's
`fuzz_targets` naming them (D-122). A fork is never fuzzed (D-083). bench_kit's marker is asked before each target and
any exit but 0 stops the rest (D-064, D-123), except that another project's busy check (exit 4) may be waited out for
up to `wait_min` minutes (T-104, D-123 amended); the first target's turn writes the tree out of git objects, fetches the
crates (the network on, no build script runs) and builds every target (the network off, `RUSTC_BOOTSTRAP=1`, D-121).
Each target then runs for its time budget. A crash, an out-of-memory or a hang leaves libFuzzer's input under
`fuzz/artifacts/<target>/`; it is copied to `fuzz/<name>/<target>/` in the store (0600, never a repo) and recorded as
an open finding (check `fuzz`) that quotes the source line the crash names, so the same bug found through another
input is the same finding. Logs stay in the store beside it; a row per target goes to `reviews/<name>/fuzz.jsonl`.
A SIGTERM or Ctrl-C stops the running command's group, writes a STOPPED row and removes the scratch copy (T-108,
D-205). Runs by hand only (D-115, D-123).
"""
import contextlib
import datetime
import os
import pathlib
import re
import secrets
import shutil
import signal
import subprocess
import tempfile
import threading
import time

from fuguhiki import __version__, cleanup, gitrange, sandbox
from fuguhiki.own import floor

CARGO = "/usr/bin/cargo"
# bench_kit beside a checkout of fuguhiki, or its package (D-227).
BENCH_KITS = (pathlib.Path(__file__).resolve().parents[3] / "bench_kit", pathlib.Path("/usr/lib/bench_kit"))
NO_BENCH_KIT = "no bench_kit here: nobody was asked whether a benchmark holds the machine"
CHECK = "fuzz"
TOOL = "cargo-fuzz"
FETCH_TIMEOUT = 600
BUILD_TIMEOUT = 1800
GRACE = 120   # seconds past a target's budget before it counts as hung (libFuzzer stops itself and prints its stats)
INPUT_TIMEOUT = 30   # libFuzzer's -timeout: one input running longer is a hang, a finding
# libFuzzer's value profile (D-173): the operands of each comparison become features, so a check of several input
# bytes at once is climbed byte by byte. Without it C-15's 3-byte entry check in push_status was missed in 3 runs of
# 60 s; with it found in 36 and 51 s, at about 0.6 times the inputs a second (T-062).
VALUE_PROFILE = "-use_value_profile=1"
KINDS = {"crash": "HIGH", "leak": "MEDIUM", "oom": "MEDIUM", "timeout": "MEDIUM"}
LOCATION = re.compile(r"/work/tree/([^\s:]+):(\d+)")
# S12: a Rust panic names its place on the `panicked at` line; a sanitizer on its SUMMARY line.
CAUSE = re.compile(r"panicked at |SUMMARY: |ERROR: libFuzzer: ")
# Where the crash report starts: a panic, a sanitizer's `==pid==ERROR:` header, or libFuzzer's own. A place is looked
# for only from here on: before it, libFuzzer's NEW_FUNC lines name every function the run newly covered (T-102).
REPORT = re.compile(r"panicked at |==\d+==\s*ERROR: |SUMMARY: |ERROR: libFuzzer: ")
STATS = {"inputs": re.compile(r"stat::number_of_executed_units:\s*(\d+)"),
         "per_second": re.compile(r"stat::average_exec_per_sec:\s*(\d+)")}
OK, CRASH, STOPPED, ERROR = "OK", "CRASH", "STOPPED", "ERROR"
BUSY = 4   # bench_kit marker: a busy check holds the machine; 3 is a timed run, 5 a bench plan
WAIT_STEP = 60   # seconds between asks while another project's busy check holds the machine (T-104)
NOT_FUZZED = "not fuzzed: the target stopped on its first input"   # T-107, D-204


class FuzzError(RuntimeError):
    """Fuzzing cannot start or go on as asked (a fork, no targets, no lockfile, a fetch or a build that failed)."""


def targets_of(prof, wanted=()):
    """The targets to run, in the profile's order; a fork, an empty `fuzz_targets` and a name it lacks are refused."""
    if prof.fork:
        raise FuzzError(f"{prof.name} is a fork: forks are never built or fuzzed (D-083)")
    if not prof.fuzz_targets:
        raise FuzzError(f"{prof.name} names no fuzz_targets in its profile (D-122)")
    unknown = [t for t in wanted if t not in prof.fuzz_targets]
    if unknown:
        raise FuzzError(f"not in {prof.name}'s fuzz_targets: {', '.join(unknown)}")
    return [t for t in prof.fuzz_targets if not wanted or t in wanted]


def find_marker(places=BENCH_KITS):
    """The marker of the first bench_kit there is, or None on a machine without one (D-227)."""
    return next((place / "tools" / "marker.py" for place in places if place.is_dir()), None)


MARKER = find_marker()


def machine_free(marker=MARKER):
    """bench_kit's marker (its D-022): (exit code, last line). 0 means free; 3, 4 and 5 mean a timed run, a busy mark
    or a bench plan holds the machine. No bench_kit at all (None) is free, and `own fuzz` says that nobody was asked
    (D-227); a bench_kit without its marker is an error: nothing can say the machine is free."""
    if marker is None:
        return 0, NO_BENCH_KIT
    marker = pathlib.Path(marker)
    if not marker.is_file():
        raise FuzzError(f"no {marker}: cannot tell whether a benchmark holds the machine")
    done = subprocess.run(["/usr/bin/python", "-I", str(marker)], cwd=marker.parents[1], capture_output=True, text=True,
                          stdin=subprocess.DEVNULL, timeout=60, check=False)
    return done.returncode, ((done.stdout or done.stderr).strip().splitlines() or [""])[-1][:200]


def wait_free(marker, wait_min, sleep=time.sleep, clock=time.monotonic):
    """The marker's answer before a target: (exit code, last line, seconds waited). A busy check (exit 4) is asked
    again every WAIT_STEP seconds while `wait_min` minutes allow another ask (T-104); a timed run or a bench plan, an
    error, or a wait that runs out is returned as it stands, and the caller stops the rest."""
    start = clock()
    code, line = machine_free(marker)
    while code == BUSY and clock() - start + WAIT_STEP <= wait_min * 60:
        sleep(WAIT_STEP)
        code, line = machine_free(marker)
    return code, line, int(clock() - start)


def _execute(argv, log_path, timeout):
    """Run `argv` with its output into `log_path` (0600); the exit code, or None when it ran past `timeout`."""
    fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as log:
        process = subprocess.Popen(argv, cwd="/", stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                   start_new_session=True)
        try:
            return process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)   # the group this call started, nothing by name
            process.wait()
            return None
        except BaseException:   # a stop by hand (T-108): the group this call started goes with it
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise


def stats(text):
    return {key: int(m.group(1)) if (m := pattern.search(text)) else None for key, pattern in STATS.items()}


def to_finding(target, kind, log_text, tree, version, reproducer, pin):
    """The finding of one crash: the source line the log names (in the tree copy) as its quote, so that another input
    hitting the same line is the same finding. Without a place in the tree (a hang, an out-of-memory) it names the
    target's file."""
    lines = log_text.splitlines()
    cause = next((line.strip() for line in lines if CAUSE.search(line)), "")
    start = next((i for i, line in enumerate(lines) if REPORT.search(line)), None)
    # The cause's own place, else the first frame in the tree from the report on: a panic in the fuzz crate names a
    # path relative to it, and a C library's crash names its .so (T-102).
    place = LOCATION.search(cause) or (LOCATION.search("\n".join(lines[start:])) if start is not None else None)
    file, quote = f"fuzz/fuzz_targets/{target}.rs", f"libFuzzer {kind} in fuzz target {target}"
    if place:
        path = tree / place.group(1)
        if path.is_file():
            lines = path.read_text(errors="replace").splitlines()
            number = int(place.group(2))
            if 0 < number <= len(lines) and lines[number - 1].strip():
                file, quote = place.group(1), lines[number - 1].strip()[:300]
    message = " ".join(cause.replace("/work/tree/", "").split())[:300]
    return {"check": CHECK, "tool": TOOL, "tool_version": version, "severity": KINDS[kind], "file": file,
            "lines": [quote],
            "detail": {"target": target, "kind": kind, "place": f"{place.group(1)}:{place.group(2)}" if place else "",
                       "message": message, "reproducer": reproducer, "pin": pin}}


def run(st, prof, seconds, wanted=(), pin=None, marker=MARKER, execute=_execute, wait_min=0, sleep=time.sleep,
        clock=time.monotonic):
    """Fuzz the profile's targets for `seconds` each at `pin` (default: the profile's). Returns the rows, one per target
    reached; a busy marker ends the list with a STOPPED row, after up to `wait_min` minutes of waiting when it is
    another project's busy check (T-104), and so does a SIGTERM or Ctrl-C, naming what it cut short (T-108).
    `execute(argv, log_path, timeout)` runs a command, `sleep` and `clock` time the wait; tests pass fakes."""
    if seconds <= 0:
        raise FuzzError("seconds must be positive")
    if wait_min < 0:
        raise FuzzError("wait-min must be 0 or more")
    names = targets_of(prof, wanted)
    try:
        head = gitrange.resolve(prof.repo, pin or prof.pin)
    except gitrange.GitError as exc:
        raise FuzzError(f"{pin or prof.pin!r} is not a commit in {prof.repo}: {exc}") from None
    run_id = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)
    out = st.fuzz_dir(prof.name)
    version = floor.pacman_version("cargo-fuzz")
    common = {"run": run_id, "pin": head, "fuguhiki": __version__, "tool_version": version, "seconds_each": seconds}
    rows = []
    target, doing, old, scratch = names[0], "the start", None, None
    try:
        old = _catch_sigterm()
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-fuzz-"))
        tree, cargo_home = scratch / "tree", scratch / "cargo"
        for i, target in enumerate(names):
            doing = f"the marker's answer before {target}"
            code, line, waited = wait_free(marker, wait_min, sleep, clock)
            if code != 0:
                after = f" after {waited // 60} min of waiting" if waited else ""
                rows.append(_log(st, prof, dict(common, target=target, status=STOPPED, when=_now(), waited_s=waited,
                                                reasons=[f"bench_kit marker exit {code}{after}: {line}"])))
                break
            if i == 0:
                doing = "the tree copy, fetch and build"
                _prepare(prof, head, tree, cargo_home, out, run_id, execute)
            doing = target
            row = _fuzz_one(st, prof, target, seconds, tree, cargo_home, out, common, execute)
            rows.append(_log(st, prof, dict(row, waited_s=waited)))
    except (Stopped, KeyboardInterrupt) as exc:   # T-108: a stop by hand leaves a row and no scratch copy
        if old is not None:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)   # a second SIGTERM must not cut the clean-up short
        why = str(exc) if isinstance(exc, Stopped) else "SIGINT"
        rows.append(_log(st, prof, dict(common, target=target, status=STOPPED, when=_now(),
                                        reasons=[f"stopped by {why} during {doing}"])))
    finally:
        if scratch is not None:
            cleanup.remove_tree(scratch)
        if old is not None:
            signal.signal(signal.SIGTERM, old)
    return rows


class Stopped(Exception):
    """A SIGTERM reached a run (T-108); its text is the signal's name."""


def _raise_stopped(signum, _frame):
    raise Stopped(signal.Signals(signum).name)


def _catch_sigterm():
    """Turn SIGTERM into `Stopped` for the length of a run, so the `finally` that removes the scratch copy runs and a
    STOPPED row is written (T-108). Returns the handler to put back, or None off the main thread, where Python allows
    no handler."""
    if threading.current_thread() is not threading.main_thread():
        return None
    return signal.signal(signal.SIGTERM, _raise_stopped)


def _prepare(prof, head, tree, cargo_home, out, run_id, execute):
    """The tree from git objects, the crates fetched (network on) and every target built (network off)."""
    tree.mkdir()
    cargo_home.mkdir()
    try:
        floor.export_tree(prof.repo, head, tree)
    except floor.FloorError as exc:
        raise FuzzError(f"tree copy: {exc}") from None
    if not (tree / "fuzz" / "Cargo.toml").is_file():
        raise FuzzError(f"no fuzz/Cargo.toml at {head[:12]} (D-122)")
    if not (tree / "fuzz" / "Cargo.lock").is_file():
        raise FuzzError(f"no fuzz/Cargo.lock at {head[:12]}: the fetch is --locked (D-122)")
    steps = (("fetch", [CARGO, "fetch", "--locked", "--manifest-path", "fuzz/Cargo.toml"], True, FETCH_TIMEOUT),
             ("build", [CARGO, "fuzz", "build"], False, BUILD_TIMEOUT))
    for step, command, network, timeout in steps:
        log_path = out / f"{run_id}-{step}.log"
        code = execute(sandbox.cargo_argv(tree, cargo_home, command, network=network), log_path, timeout)
        if code != 0:
            raise FuzzError(f"cargo {step} {'timed out' if code is None else f'exit {code}'}; log {log_path}")


def _fuzz_one(st, prof, target, seconds, tree, cargo_home, out, common, execute):
    log_path = out / f"{common['run']}-{target}.log"
    started = time.monotonic()
    command = [CARGO, "fuzz", "run", target, "--", f"-max_total_time={seconds}", f"-timeout={INPUT_TIMEOUT}",
               VALUE_PROFILE, "-print_final_stats=1"]
    code = execute(sandbox.cargo_argv(tree, cargo_home, command), log_path, seconds + GRACE)
    text = log_path.read_text(errors="replace") if log_path.exists() else ""
    row = dict(common, target=target, when=_now(), seconds=round(time.monotonic() - started), exit=code,
               log=log_path.name, **stats(text))
    found = sorted((tree / "fuzz" / "artifacts" / target).glob("*-*")) if code != 0 else []
    found = [f for f in found if f.name.split("-", 1)[0] in KINDS]
    if code == 0:
        return dict(row, status=OK, reasons=[], fuzzed=True)
    # T-107, D-204: a target that stopped on its first input (libFuzzer runs the empty one first) fuzzed nothing,
    # whatever it found; its finding is still filed, but the run does not count the target as fuzzed.
    fuzzed = (row.get("inputs") or 0) > 1
    first_only = [] if fuzzed else [NOT_FUZZED]
    row = dict(row, fuzzed=fuzzed)
    if not found:
        return dict(row, status=ERROR,
                    reasons=["timed out" if code is None else f"exit {code} without a reproducer", *first_only])
    keep = out / target
    keep.mkdir(mode=0o700, exist_ok=True)
    first = found[0]
    shutil.copyfile(first, keep / first.name)
    (keep / first.name).chmod(0o600)
    kind = first.name.split("-", 1)[0]
    finding = st.record(prof.name, to_finding(target, kind, text, tree, common["tool_version"], first.name,
                                              common["pin"]))
    return dict(row, status=CRASH, reasons=[f"{kind}: {len(found)} reproducer(s)", *first_only], kind=kind,
                finding_id=finding["id"], reproducer=first.name)


def _log(st, prof, row):
    st.log_review(prof.name, row, log="fuzz.jsonl")
    return row


def _now():
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
