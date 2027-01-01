"""The command line (DESIGN 8, 11, D-026, D-028, D-055, D-080): `python -m fuguhiki audit --repo DIR --range A..B
--pack nai --model M --out DIR`, and `python -m fuguhiki own status [--json]` for the own-projects store, `own floor`
for its scanners, `own review` for its reviewer (D-109, D-112), `own sweep` for both over the fleet, by hand (D-115), and `own gate`,
`own stamp` and `own stamp verify` for the release gate and its stamp (D-113). `audit` wires the pieces: gitrange turns the range into units, the prefilter raises deterministic flags, the runner reviews
each unit chunk by chunk (resumable, cached), and the report merges and writes the draft. It reads the audited repo
only and writes solely under `--out`, outside that repo (D-026).
"""
import argparse
import codecs
import collections
import datetime
import itertools
import json
import locale
import pathlib
import sys
import time
from urllib.parse import urlparse

from fuguhiki import aurview, gitrange, invoke, packs, pkgtree, pr, prefilter, report, runner, sandbox
from fuguhiki.own import check, fast, floor, fuzz, letter, profile, reader, review, settle, stamp, status, store, sweep
from fuguhiki.terminal import say


def audit(repo, spec, pack_name, model, out, claude="claude", timeout=600):
    """Review `spec` (base..head) of `repo` with `pack_name`; write the draft under `out`. Returns (run, markdown)."""
    if ".." not in spec:
        raise ValueError(f"--range must be base..head, got {spec!r}")
    if not invoke.is_full_model_id(model):
        raise ValueError(f"--model must be a full id such as claude-opus-5-5, not {model!r}")
    repo_path, out_path = pathlib.Path(repo).resolve(), pathlib.Path(out).resolve()
    if out_path == repo_path or repo_path in out_path.parents:
        # D-026: fuguhiki never writes into the audited checkout (T-025 F7).
        raise ValueError(f"--out {out} is inside the audited repo {repo}; choose a directory outside it")
    base, head = spec.split("..", 1)
    pack = packs.load(pack_name)
    run, verdicts = _review_range(repo, base, head, pack, model, out, claude, timeout)
    repo_name = pathlib.Path(repo).resolve().name
    markdown = report.write(verdicts, repo_name, spec, model, out)
    return run, markdown


def _review_range(repo, base, head, pack, model, out, claude, timeout, max_calls=None):
    """gitrange units of base..head, reviewed (resumable, cached) and merged with the prefilter's flags."""
    units = list(gitrange.units(repo, base, head)) if max_calls is None else _pr_units(repo, base, head, max_calls)
    with store.calls_alone(store.default_root(), f"an audit of {pathlib.Path(repo).resolve().name}"):
        run = runner.run_units(units, pack, model, out, claude=claude, timeout=timeout)
    results = runner.load_results(out, pack, model)
    return run, [report.merge(u, prefilter.flags(pack, u), runner.combine(u, results.get(u.commit, []))) for u in units]


def _pr_units(mirror, base, head, max_calls):
    """A pull request's units, none loaded when its commits alone are over the cap (D-229)."""
    pr.within(len(gitrange.commits(mirror, base, head)), max_calls)
    units = list(gitrange.units(mirror, base, head))
    pr.within(sum(max(1, len(u.chunks)) for u in units), max_calls, "call(s)")
    return units


def pr_review(remote, ref, target, model, out, state, claude="claude", timeout=600, max_calls=pr.MAX_CALLS):
    """A stranger's PR (T-035, D-136): fetched into fuguhiki's mirror, reviewed with the `pr` pack, the draft written
    0600 under `out` for the owner. Returns (run, summary lines): the lines are all a session may read."""
    if not invoke.is_full_model_id(model):
        raise ValueError(f"--model must be a full id such as claude-sonnet-5-5, not {model!r}")
    mirror, base, head = pr.fetch(remote, ref, target, state)
    pack = packs.load("pr")
    out_path = pathlib.Path(out)
    out_path.mkdir(parents=True, exist_ok=True, mode=0o700)
    out_path.chmod(0o700)
    run, verdicts = _review_range(mirror, base, head, pack, model, out_path, claude, timeout, max_calls)
    name = pathlib.PurePosixPath(urlparse(remote).path).name.removesuffix(".git") or "pr"
    report.write(verdicts, name, f"{base[:12]}..{head[:12]} ({ref} into {target})", model, out_path)
    for path in out_path.iterdir():   # the report quotes the PR's lines: the owner's to read, no one else's
        if path.is_file():
            path.chmod(0o600)
    return run, pr.summary(verdicts, packs.categories(pack)) + [f"report (the owner's to read, 0600): "
                                                                 f"{out_path / f'report-{name}.md'}"]


def pr_plan(remote, ref, target, state, max_calls=pr.MAX_CALLS):
    """The units and their size, nothing called: one line per commit, no text of the PR."""
    mirror, base, head = pr.fetch(remote, ref, target, state)
    units = _pr_units(mirror, base, head, max_calls)
    prompt = len(packs.load("pr").system_prompt.encode("utf-8"))
    calls = sum(max(1, len(u.chunks)) for u in units)
    size = sum(u.size for u in units)
    lines = [f"{u.commit[:12]}: {u.size / 1000:.1f} KB, {len(u.chunks)} call(s), {len(u.unread)} unread"
             for u in units]
    lines.append(f"{len(units)} commit(s), {calls} call(s), {size / 1000:.1f} KB of diff; about "
                 f"{(size + calls * prompt) // 4 // 1000 + 1}k input tokens (bytes / 4)")
    return lines


def main(argv=None):
    encoding = locale.getpreferredencoding(False)
    if codecs.lookup(encoding).name != "utf-8":   # code under review, reports and logs hold any character (D-247)
        say(f"fuguhiki: the locale's encoding is {encoding}, not UTF-8: set PYTHONUTF8=1 or a UTF-8 LANG", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(prog="fuguhiki")
    sub = parser.add_subparsers(dest="command", required=True)
    au = sub.add_parser("audit", help="review a commit range and write a draft report")
    au.add_argument("--repo", required=True, help="the audited checkout (read-only)")
    au.add_argument("--range", dest="spec", required=True, help="base..head")
    au.add_argument("--pack", default="nai", help="rule pack name (default: nai)")
    au.add_argument("--model", required=True, help="full model id, e.g. claude-opus-5-5")
    au.add_argument("--out", required=True, help="output directory (outside the audited repo)")
    au.add_argument("--claude", default="claude", help="the claude binary (default: claude)")
    au.add_argument("--timeout", type=int, default=600, help="per-unit timeout in seconds")
    pq = sub.add_parser("pr", help="review a stranger's pull request with the pr pack, never reading or running it "
                        "(T-035, D-136); prints counts only, the report is the owner's")
    pq.add_argument("--remote", required=True, help="the repository's https:// or file:// URL")
    pq.add_argument("--ref", required=True, help="the PR's head ref, e.g. refs/pull/7/head")
    pq.add_argument("--target", required=True, help="the branch the PR targets, e.g. main")
    pq.add_argument("--model", required=True, help="full model id, e.g. claude-sonnet-5-5")
    pq.add_argument("--out", required=True, help="output directory, made 0700; its report is for the owner only")
    pq.add_argument("--plan", action="store_true", help="fetch and print the commits and their size; call nothing")
    pq.add_argument("--max-calls", type=int, default=pr.MAX_CALLS, metavar="N",
                    help="stop before the first call when the pull request needs more than N (default: %(default)s)")
    pq.add_argument("--state", help="where the mirror lives (default: $XDG_STATE_HOME/fuguhiki)")
    pq.add_argument("--claude", default="claude", help="the claude binary (default: claude)")
    pq.add_argument("--timeout", type=int, default=600, help="per-unit timeout in seconds")
    av = sub.add_parser("aur-view", help="the packages of an `aur view` directory through aur-scan, from the last "
                        "viewed revision to HEAD (T-018, D-184); counts on stdout, no model call")
    av.add_argument("dir", help="the directory `aur view` hands to $AUR_PAGER")
    av.add_argument("--json", action="store_true",
                    help="D-185's contract for an AUR helper's review pane instead of the counts")
    av.add_argument("--view-db", help="aur view's records (default: $AUR_VIEW_DB or $XDG_DATA_HOME/aurutils/view)")
    av.add_argument("--scanner", default="aur-scan", help="the aur-scan binary (default: aur-scan)")
    own = sub.add_parser("own", help="the own-projects mode (DESIGN 11)")
    own_sub = own.add_subparsers(dest="own_command", required=True)
    st = own_sub.add_parser("status", help="per-project counts from the private store (D-066)")
    st.add_argument("--json", action="store_true", help="the status contract other tools read")
    st.add_argument("--store", help="store directory (default: $XDG_STATE_HOME/fuguhiki/own)")
    mk = own_sub.add_parser("mark", help="record a project's answer to findings it was sent (D-154), one answer for all "
                            "ids given; a project records its own repairs this way (--as real --fixed-in COMMIT)")
    mk.add_argument("--profile", required=True, help="profile name in the store")
    mk.add_argument("--id", dest="fids", required=True, nargs="+", metavar="ID",
                    help=f"the finding ids, whole or their first {store.SHORT} digits or more; one that is unknown stops all")
    mk.add_argument("--as", dest="verdict", required=True, choices=store.VERDICTS, help="the project's answer")
    mk.add_argument("--reason", default="", help="'later' or a remark for real; required for the others")
    mk.add_argument("--fixed-in", dest="fixed_in", metavar="COMMIT",
                    help="with real: the commit of the profile's repo that repairs them; they are open until it is read")
    mk.add_argument("--store", help="store directory (default: $XDG_STATE_HOME/fuguhiki/own)")
    se = own_sub.add_parser("settle", help="close the repaired findings that a review made after the repair did not report again; "
                            "calls no model (T-217, D-274)")
    se.add_argument("--profile", required=True, help="profile name in the store")
    se.add_argument("--dry-run", dest="dry_run", action="store_true", help="say what would be closed; close nothing")
    se.add_argument("--store", help="store directory (default: $XDG_STATE_HOME/fuguhiki/own)")
    sh = own_sub.add_parser("show", help="a project's open findings, by kind and file, on the terminal (T-186, D-260)")
    sh.add_argument("--profile", required=True, help="profile name in the store")
    sh.add_argument("--full", action="store_true", help="also who could use it, the whole quote and the explanation")
    sh.add_argument("--store", help="store directory (default: $XDG_STATE_HOME/fuguhiki/own)")
    le = own_sub.add_parser("letter", help="a letter to a project about its open findings: its frame, or a check of it (T-184, D-265)")
    le.add_argument("--profile", required=True, help="profile name in the store")
    what = le.add_mutually_exclusive_group(required=True)
    what.add_argument("--to", metavar="FILE", help="write the frame there, 0600: every open finding without its text; FILE must not exist")
    what.add_argument("--check", metavar="FILE", help="compare a finished letter with the store")
    le.add_argument("--store", help="store directory (default: $XDG_STATE_HOME/fuguhiki/own)")
    ck = own_sub.add_parser("check", help="a second look at findings, by calls of their own that only read: REAL, WRONG or UNSURE "
                            "(T-183, D-267)")
    ck.add_argument("--profile", required=True, help="profile name in the store")
    ck.add_argument("--id", dest="ids", action="append", default=[], metavar="ID", help="a finding to look at (repeatable; default: "
                    "every open one of the reviewer without a second look)")
    ck.add_argument("--pin", help="the commit to look at (default: for each finding the one it was found at)")
    ck.add_argument("--model", required=True, help="full model id, e.g. claude-opus-5-6")
    ck.add_argument("--timeout", type=int, default=900, help="per-call timeout in seconds")
    ck.add_argument("--plan", action="store_true", help="print the calls and their size; call nothing")
    ck.add_argument("--limit", type=int, metavar="N", help="stop before a call that could pass N new tokens in this run, or after two "
                    "calls in a row that failed; a call under way is not cut (D-260)")
    ck.add_argument("--store", help="store directory (default: $XDG_STATE_HOME/fuguhiki/own)")
    fl = own_sub.add_parser("floor", help="the deterministic scanners over a project at a pin (T-044)")
    fl.add_argument("--profile", required=True, help="profile name in the store")
    fl.add_argument("--pin", default="HEAD", help="commit to scan (default: HEAD of the profiled repo)")
    fl.add_argument("--store", help="store directory (default: $XDG_STATE_HOME/fuguhiki/own)")
    rv = own_sub.add_parser("review", help="the sandboxed reviewer over a commit range or a whole tree (D-109, D-112)")
    rv.add_argument("--profile", required=True, help="profile name in the store")
    span = rv.add_mutually_exclusive_group(required=True)
    span.add_argument("--range", dest="spec", help="base..head in the profiled repo")
    span.add_argument("--whole", action="store_true", help="the whole tree at --pin, covering every commit before it")
    span.add_argument("--files", nargs="+", metavar="PATH",
                      help="only these folders and files of the tree at --pin; covers no commit, and the gate adds such reads up "
                           "file by file (T-187, D-261)")
    span.add_argument("--unread", action="store_true",
                      help="what no review has read as it is at --pin: each file as it changed since it was last read, or all of a "
                           "new one; covers no commit, as --files (T-228, D-287)")
    span.add_argument("--resume", metavar="RUN",
                      help="go on with run RUN: only its calls that were never made or did not end OK, at its commit and on "
                           "its model (T-171, D-256)")
    span.add_argument("--follow-up", dest="follow_up", metavar="RUN",
                      help="complete run RUN: one call per call of it that left files of the copy unread (T-111, D-207)")
    span.add_argument("--entry-points", dest="entry_points", action="store_true",
                      help="one call over the profile's entry points and the files of its sinks' call sites at --pin; "
                           "covers no commit (T-113, D-208, D-209)")
    rv.add_argument("--pin", default="HEAD", help="with --whole, --files, --unread or --entry-points: the commit to review (default: "
                                                    "HEAD)")
    rv.add_argument("--pack", choices=review.PACKS, help="with --files: ask this pack's question instead of the reviewer's. "
                    "lost-data: how the code loses or damages a user's data with nobody attacking (T-188, D-262)")
    rv.add_argument("--model", required=True, help="full model id, e.g. claude-sonnet-5-5")
    rv.add_argument("--timeout", type=int, default=900, help="per-call timeout in seconds")
    rv.add_argument("--plan", action="store_true", help="print the calls and their size; call nothing")
    rv.add_argument("--limit", type=int, metavar="N", help="with --range, --whole, --files, --unread or --resume: stop before a call that could pass "
                    "N new tokens in this run, or after two calls in a row that failed; a call under way is not cut (D-260). With --resume "
                    "N counts the whole run, with what it has used before (D-279)")
    rv.add_argument("--packages", action="store_true", help="with --range: read the npm and PyPI packages the range's "
                    "lockfiles add, one call each, instead of the code review (D-195; by hand, never in the hook)")
    rv.add_argument("--store", help="store directory (default: $XDG_STATE_HOME/fuguhiki/own)")
    gt = own_sub.add_parser("gate", help="whether a project may be stamped at a pin (D-113)")
    gt.add_argument("--profile", required=True, help="profile name in the store")
    gt.add_argument("--pin", default="HEAD", help="the commit to release (default: HEAD)")
    gt.add_argument("--store", help="store directory (default: $XDG_STATE_HOME/fuguhiki/own)")
    sp = own_sub.add_parser("stamp", help="make the release stamp, or `verify` a repo's committed one (D-113)")
    sp.add_argument("action", nargs="?", choices=["verify"], help="verify the stamp committed in --repo")
    sp.add_argument("--profile", help="profile name in the store (to make a stamp)")
    sp.add_argument("--pin", default="HEAD", help="the commit to stamp (default: HEAD)")
    sp.add_argument("--repo", help="with verify: the repo whose HEAD carries .auditer-stamp")
    sp.add_argument("--waits", nargs=2, action="append", default=[], metavar=("ID", "TEXT"),
                    help="name an accepted LOW finding in the stamp, by its file and this text; once for each (D-301)")
    sp.add_argument("--store", help="store directory (default: $XDG_STATE_HOME/fuguhiki/own)")
    fz = own_sub.add_parser("fuzz", help="by hand (D-123): the profile's cargo-fuzz targets in the sandbox, bench_kit's "
                            "marker before each; a crash is a finding, its reproducer in the store (D-122)")
    fz.add_argument("--profile", required=True, help="profile name in the store")
    fz.add_argument("--seconds", type=int, required=True, help="fuzzing time per target")
    fz.add_argument("--target", action="append", default=[], help="one of the profile's fuzz_targets (repeatable; "
                    "default: all)")
    fz.add_argument("--pin", help="the commit to fuzz (default: the profile's pin)")
    fz.add_argument("--wait-min", type=int, default=0, help="before a target, wait up to this many minutes for "
                    "another project's busy check to end, asked each minute (T-104; default 0: stop the rest at once); "
                    "a timed run or a bench plan always stops the rest")
    fz.add_argument("--plan", action="store_true", help="print the targets and the time; build and run nothing")
    fz.add_argument("--store", help="store directory (default: $XDG_STATE_HOME/fuguhiki/own)")
    fa = own_sub.add_parser("fast", help="the commit fast pass over the staged index (D-124): secrets, shell, new "
                            "packages; exit 0 pass, 1 blocked, 2 could not run; `accept` records an override (D-126)")
    fa.add_argument("action", nargs="?", choices=["accept", "stats"], help="accept: one hit after a look, with "
                    "--reason; stats: the run log's counts per repo (D-166)")
    fa.add_argument("--days", type=int, default=7, help="with stats: how far back (default 7)")
    fa.add_argument("--repo", default=".", help="the repo being committed (default: the current directory)")
    fa.add_argument("--package", help="with accept: REGISTRY:NAME (crates.io, pypi, npm or go); for a known malicious "
                    "entry the key the blocked line prints, REGISTRY:NAME:ENTRY (D-232)")
    fa.add_argument("--secret", help="with accept: FILE:RULE, as the blocked line printed it, with the file staged; it "
                    "holds in this repo for the staged lines only (D-165)")
    fa.add_argument("--reason", help="with accept: why it may pass (required)")
    fa.add_argument("--slow", action="store_true", help="no cap on registry lookups (crates.io at 1 a second); fills "
                    "the cache a large lockfile change needs (D-127)")
    fa.add_argument("--fetch-datadog", action="store_true", help="fetch Datadog's malicious npm and PyPI names (GitHub, "
                    "names only, D-140) for the malicious list, then exit")
    fa.add_argument("--refresh", action="store_true", help="fetch every list the pass reads, by hand: the top names, "
                    "Datadog's names and OSV's crates.io, PyPI, npm and Go databases (D-170)")
    fa.add_argument("--fetch-lists", action="store_true", help="fetch the top PyPI and npm names for the look-alike "
                    "rule (hugovk's list, npm-high-impact; names only, D-147), then exit")
    fa.add_argument("--store", help="store directory (default: $XDG_STATE_HOME/fuguhiki/own)")
    sw = own_sub.add_parser("sweep", help="by hand, never on a timer (D-115): the floor over every profile with "
                            "sweep = true, then the review plan with its tokens; --review runs the reviews")
    sw.add_argument("--review", action="store_true", help="also run the planned reviews that fit --budget (spends "
                    "tokens; on the owner's go)")
    sw.add_argument("--model", help="with --review: full model id, e.g. claude-sonnet-5-5")
    sw.add_argument("--budget", type=int, default=300_000, help="input tokens the review part may spend (default "
                    "300000, owner 2026-10-22)")
    sw.add_argument("--retry", action="append", default=[], metavar="NAME", help="run a range whose last run was "
                    "INCONCLUSIVE again (repeatable)")
    sw.add_argument("--timeout", type=int, default=900, help="per-call timeout in seconds")
    sw.add_argument("--store", help="store directory (default: $XDG_STATE_HOME/fuguhiki/own)")
    args = parser.parse_args(argv)

    # D-143: the billing path is read before any `claude` call and named once; a bad billing.toml stops here.
    if (args.command in ("audit", "pr")
            or args.command == "own" and (args.own_command in ("review", "check") or args.own_command == "sweep" and args.review)):
        try:
            say(invoke.billing().line(), flush=True)
        except invoke.BillingError as exc:
            say(f"fuguhiki: {exc}", file=sys.stderr)
            return 2

    if args.command == "own":
        return _own(args)

    if args.command == "aur-view":
        try:
            records = aurview.check(args.dir, args.view_db, scanner=args.scanner)
        except (aurview.AurViewError, pkgtree.PkgTreeError, gitrange.GitError, OSError) as exc:
            say(f"fuguhiki: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(aurview.report(records, args.dir), indent=1))
        else:
            say(*aurview.summary(records))
        return 0

    if args.command == "pr":
        state = args.state or str(store.default_root().parent)
        try:
            if args.plan:
                say(*pr_plan(args.remote, args.ref, args.target, state, args.max_calls))
                return 0
            run, lines = pr_review(args.remote, args.ref, args.target, args.model, args.out, state,
                                   claude=args.claude, timeout=args.timeout, max_calls=args.max_calls)
        except gitrange.GitError as exc:   # it may quote a path of the pull request
            say(f"fuguhiki: git failed on the fetched commits; what it said is in "
                f"{pr.keep(pathlib.Path(state) / 'pr', str(exc).encode())}", file=sys.stderr)
            return 2
        except (ValueError, pr.PrError, FileNotFoundError, RuntimeError) as exc:
            say(f"fuguhiki: {exc}", file=sys.stderr)
            return 2
        say(*lines)
        say(f"reviewed {len(run.reviewed)}, resumed {len(run.skipped)}; "
              f"{invoke.token_line(runner.run_tokens(args.out))}")
        if run.stopped:
            say(f"stopped: {'; '.join(run.stop_reason)} (rerun to resume)", file=sys.stderr)
            return 1
        return 0

    if args.command == "audit":
        try:
            run, _ = audit(args.repo, args.spec, args.pack, args.model, args.out,
                           claude=args.claude, timeout=args.timeout)
        except (ValueError, gitrange.GitError, FileNotFoundError, RuntimeError) as exc:  # RuntimeError: T-025 F10
            say(f"fuguhiki: {exc}", file=sys.stderr)
            return 2
        reviewed, skipped = len(run.reviewed), len(run.skipped)
        say(f"reviewed {reviewed}, resumed {skipped}; {invoke.token_line(runner.run_tokens(args.out))}; "
              f"draft in {args.out}")
        if run.stopped:
            say(f"stopped: {'; '.join(run.stop_reason)} (rerun to resume)", file=sys.stderr)
            return 1
        return 0
    return 2


def _floor(args):
    """`own floor`: every floor check, findings into the store, counts and tool names out (D-065: no finding text)."""
    try:
        st = store.Store(args.store or store.default_root())
        prof = {p.name: p for p in st.profiles()}.get(args.profile)
        if prof is None:
            raise store.StoreError(f"no profile {args.profile!r} in {st.root / 'profiles'}")
        done = floor.sweep(st, prof, args.pin)
    except (store.StoreError, profile.ProfileError, floor.FloorError) as exc:
        say(f"fuguhiki: {exc}", file=sys.stderr)
        return 2
    return _floor_report(prof, done)


def _floor_report(prof, done):
    """The floor's counts and tool names (D-065: no finding text); 1 when a check did not run."""
    say(f"{prof.name} at {done.sha[:12]}: {len(done.unread)} unread (symlinks, submodules, unsafe names, "
          f"browser-saved pages)")
    for path, why in done.unread:
        if why.startswith((floor.SAVED_PAGE, floor.TOO_LARGE, floor.UNWRITABLE)):
            say(f"  not scanned: {path} ({why}; the gate counts it, D-230)")
    for c in done.checks:
        say(f"  {c.tool} {c.version}: {c.status}{' (' + c.reason + ')' if c.reason else ''}; "
              f"{c.raw} reported, {len(c.findings)} stored")
        if c.databases:
            say(f"    databases downloaded: {', '.join(f'{k} {v}' for k, v in c.databases.items())}")
        if c.left_out:
            say(f"    left out, the profile's unbuilt_lockfiles (D-224): {', '.join(c.left_out)}")
        if c.unread:
            kinds = sorted(collections.Counter(floor.kind(path) for path in c.unread).items())
            say(f"    not scanned, lockfiles of a kind osv-scanner is not given (D-300): {', '.join(f'{k} {n}' for k, n in kinds)}")
        if c.silenced:
            say(f"    told to be quiet by a comment on {c.silenced} line(s) of the tree (D-230)")
    closing = "statuses kept: a fork's are its workbench's (D-106)" if prof.fork else \
        f"fixed {done.fixed}, reopened {done.reopened} (D-114)"
    say(f"  new findings: {done.new}; {closing}")
    if done.unbuilt:
        say(f"  accepted: {done.unbuilt} open finding(s) of an unbuilt lockfile (D-224)")
    if done.merged:
        say(f"  merged: {done.merged} row(s) of an advisory stored again under a longer alias list (D-223)")
    not_run = [c.tool for c in done.checks if c.status in store.NOT_RUN]
    if not_run:
        say(f"checks that did not run: {', '.join(not_run)} (the gate counts them, D-059)", file=sys.stderr)
        return 1
    return 0


def _span(base, head, files=(), since=None):
    if since is not None:
        return f"{len(files)} file(s) not read as they are at {head}"
    if files:
        return f"{len(files)} named path(s) at {head}"
    return f"whole tree at {head}" if base is None else f"{base}..{head}"


def _to_read(call):
    """What a call is told to read in the copy, by size (D-255): the figures measured on other calls do not know it."""
    size = call["to_read"]
    what = "made first, the entry points" if call.get("entry_points") else "them"
    return f"{what}: {size / 1000:.0f} KB to read, ~{round(size / 1000 * review.TOKENS_PER_KB):,} tokens; " if size else ""


def _call_line(i, call, system_prompt):
    return (f"  call {i}: {len(call['files'])} file(s), diff {call['diff_bytes'] / 1000:.0f} KB, "
            f"{len(call['over'])} too large to show; {_to_read(call)}prompt ~{review.prompt_tokens(call, system_prompt):,} tokens")


def _review_plan(prof, base, head, st, model, files=(), pack=None, since=None):
    proto = review.prototype_of(prof)
    base_sha, head_sha = review.resolve_range(prof.repo, base, head)
    calls, left = review.plan_calls(prof.repo, base_sha, head_sha, review.for_pack(prof, pack), review.hinted(st, prof, pack),
                                    prototype=proto and proto[2], only=review.part_paths(prof.repo, head_sha, files), since=since)
    system_prompt = review.load_pack(prof, pack)[0]
    if pack:
        say(f"pack {pack}: its own question, and findings that count like any other in the gate (D-262)")
    say(f"{prof.name} {_span(base, head, files, since)}: {len(calls)} call(s); {len(left.lockfiles)} lockfile(s) left to the floor, "
        f"{left.claims} claim file(s) left out, {len(left.unshown)} licence or standard file(s) not shown")
    if since is not None:
        read = [f"{n} as changed since {commit[:12]}" for commit, n in collections.Counter(since.values()).items()]
        say("  " + ", ".join(read + ([f"{len(files) - len(since)} never read, shown whole"] if len(files) > len(since) else [])))
    if left.spikes or left.binaries:
        say(f"  not reviewed: {left.spikes} file(s) under spikes/, {len(left.binaries)} binary file(s) (D-231)")
    if proto:
        say(f"  prototype: {proto[2]}, read-only beside the copy (D-116)")
    for i, call in enumerate(calls, 1):
        say(_call_line(i, call, system_prompt))
    kind = "whole-tree" if base is None and since is None else "range"
    say(f"  prompts ~{sum(review.prompt_tokens(c, system_prompt) for c in calls):,} tokens; "
          + review.size_line(review.measured(st, model, kind=kind), len(calls), model,
                             review.price(st, prof.name, model, calls, kind, pack)))


def _without_diff(prompt):
    """A prompt's lines with the lists of files, and `[the diff]` in place of the change itself."""
    lines, diff = prompt.split("\n"), False
    for line, after in zip(lines, [*lines[1:], ""]):
        if line.startswith("<<DATA "):
            diff = after.startswith("diff --git ")
            if diff:
                yield "[the diff]"
        elif line.startswith("<<END "):
            diff = False
        elif not diff:
            yield line


def _span_of(args):
    """(base, head) from --whole, --files or --unread with --pin, or from --range; None after printing why the range is malformed."""
    if args.whole or args.files or args.unread:
        return None, args.pin
    if ".." not in args.spec:
        say(f"fuguhiki: --range must be base..head, got {args.spec!r}", file=sys.stderr)
        return None
    return tuple(args.spec.split("..", 1))


def _profile_of(args):
    st = store.Store(args.store or store.default_root())
    prof = {p.name: p for p in st.profiles()}.get(args.profile)
    if prof is None:
        raise store.StoreError(f"no profile {args.profile!r} in {st.root / 'profiles'}")
    return st, prof


def _fuzz(args):
    """`own fuzz`: statuses, counts and finding ids out, never a crash's text (D-065). 0 when every target ran clean,
    1 when one crashed, failed or the marker stopped the rest, 2 when fuzzing could not start."""
    try:
        st, prof = _profile_of(args)
        names = fuzz.targets_of(prof, args.target)
        if args.plan:
            wait = f", a busy check waited out up to {args.wait_min} min" if args.wait_min else ""
            say(f"{prof.name} at {args.pin or prof.pin}: {len(names)} target(s) ({', '.join(names)}), "
                  f"{args.seconds} s each after one build; bench_kit's marker before each{wait}; no tokens")
            return 0
        if fuzz.MARKER is None:
            say(f"  {fuzz.NO_BENCH_KIT} (D-227)")
        rows = fuzz.run(st, prof, args.seconds, args.target, pin=args.pin, wait_min=args.wait_min)
    except (store.StoreError, profile.ProfileError, fuzz.FuzzError, sandbox.SandboxError) as exc:
        say(f"fuguhiki: {exc}", file=sys.stderr)
        return 2
    for row in rows:
        why = f" ({'; '.join(row['reasons'])})" if row["reasons"] else ""
        counts = "" if row["status"] == fuzz.STOPPED else \
            f"; {row.get('inputs') or 0:,} inputs, {row.get('per_second') or 0:,} a second, {row['seconds']} s"
        found = f"; finding {row['finding_id']}" if row.get("finding_id") else ""
        waited = f"; waited {row['waited_s'] // 60} min first" if row.get("waited_s") and \
            row["status"] != fuzz.STOPPED else ""
        say(f"  {row['target']}: {row['status']}{why}{counts}{found}{waited}")
    fuzzed = sum(1 for r in rows if r.get("fuzzed"))
    say(f"{prof.name} at {rows[0]['pin'][:12]}: {len(rows)} of {len(names)} target(s) reached, {fuzzed} fuzzed")
    return 0 if all(r["status"] == fuzz.OK for r in rows) and len(rows) == len(names) else 1


def _withheld(st, prof, row, indent="    "):
    """A safeguard-stopped call's findings are not stored (D-037, D-193); how many and where to read them (T-121)."""
    if row.get("withheld"):
        say(f"{indent}{row['withheld']} finding(s) in the output, not stored (D-037): "
              f"{st.review_dir(prof.name) / row['raw']}")


def _resume(args):
    """`own review --resume RUN` (T-171, D-256): the calls a run that broke off still owes; output and exit code as
    `own review`'s. With `--plan`, those calls and their size; nothing is called."""
    if args.packages:
        say("fuguhiki: --packages takes --range, not --resume", file=sys.stderr)
        return 2
    try:
        st, prof = _profile_of(args)
        if args.plan:
            rows, todo, *_ = review.resume_calls(st, prof, args.resume, args.model)
            first, system_prompt = rows[0], review.load_pack(prof, review.pack_of(rows[0]))[0]
            say(f"{prof.name} run {args.resume} ({review.span_of(first)}): "
                f"{len(todo)} of {first['parts']} call(s) to make")
            say(*_so_far(rows, todo))
            for part, call in todo:
                say(_call_line(part, call, system_prompt))
            kind = review.call_kind(dict(first, follow_up=False))
            priced = review.price(st, prof.name, args.model, [call for _, call in todo], kind, review.pack_of(first))
            say("  " + review.size_line(review.measured(st, args.model, kind=kind), len(todo), args.model, priced))
            return 0
        lines = _Lines(st, prof, limit=args.limit)
        rows = review.resume(st, prof, args.resume, args.model, timeout=args.timeout, progress=lines)
    except (store.StoreError, profile.ProfileError, review.ReviewError, gitrange.GitError,
            sandbox.SandboxError) as exc:
        say(f"fuguhiki: {exc}", file=sys.stderr)
        return 2
    code = _say_rows(prof, rows, f"run {args.resume}, {len(rows)} of {rows[0]['parts']} call(s) made", lines)
    say(f"run {args.resume} in all: {lines.used:,} new tokens")
    return max(code, _settle_after(st, prof))


def _so_far(rows, todo):
    """What a run that goes on has used, and which of its calls are made for the first time and which again, with why (D-279)."""
    latest, sizes = {row["part"]: row for row in rows}, [invoke.new_tokens(row.get("tokens")) for row in rows]
    never = [str(part) for part, _ in todo if part not in latest]
    again = [f"{part}, which ended {latest[part]['status']} ({(latest[part].get('reasons') or ['no reason in the log'])[0][:120]})"
             for part, _ in todo if part in latest]
    yield f"  used so far: {sum(sizes):,} new tokens in {len(rows)} call(s), the largest {max(sizes):,}"
    yield f"  never made: {'call ' + ', '.join(never) if never else 'none'}"
    yield f"  made a second time: {'call ' + '; call '.join(again) if again else 'none'}"


class _Lines(review.Progress):
    """A review's calls on the terminal, each when it ends, also into a file (T-186, D-260). The run's id comes first, so a
    run that is stopped by hand can go on with `--resume`."""

    def __init__(self, st, prof, what="call", limit=None):
        super().__init__(limit)
        self.st, self.prof, self.what, self.calls = st, prof, what, 0

    def goes_on(self, rows, todo, kinds):
        super().goes_on(rows, todo, kinds)
        say(*_so_far(rows, todo), flush=True)

    def begins(self, run_id, calls):
        self.calls = calls
        say(f"run {run_id}: {calls} {self.what}(s) to make", flush=True)

    def made(self, row):
        what = "follow-up of call" if row.get("follow_up") else "call"
        counts = ", ".join(f"{k} {v}" for k, v in (row.get("findings") or {}).items() if v) or "no finding"
        answered = ", ".join(f"{k} {v}" for k, v in (row.get("hints") or {}).items() if v)
        say(f"  {what} {row['part']}/{row['parts']}: {row['status']} {row['verdict'] or '-'}; {counts}; "
            f"{'hints: ' + answered + '; ' if answered else ''}"
            f"{row.get('tool_calls', 0)} tool calls, {row.get('reads_outside', 0)} outside the copy; "
            f"{invoke.token_line(row.get('tokens'))}")
        _withheld(self.st, self.prof, row)
        sys.stdout.flush()


def _total(rows):
    total = None
    for row in rows:
        total = invoke.add_tokens(total, row.get("tokens"))
    return invoke.token_line(total)


def _say_rows(prof, rows, span, lines):
    """The total of a review whose calls `lines` has told; 1 when one of them is not OK or calls are left to make."""
    part = bool(rows[0].get("paths"))
    say(f"{prof.name} {span}: {'covers no commit' if part else '%d commit(s)' % len(rows[0]['commits'])}; {_total(rows)}")
    if lines.stopped:
        say(f"stopped with {lines.calls - len(rows)} call(s) left: {lines.stopped}; `own review --profile {prof.name} --resume {rows[0]['run']} "
            f"--model {rows[0]['model']}` makes the calls that are left, and a --limit there counts the {lines.used:,} too (D-279)",
            file=sys.stderr)
        return 1
    not_ok = [r for r in rows if r["status"] != invoke.OK]
    if not_ok and part:
        say(f"{len(not_ok)} call(s) not OK: `--resume {rows[0]['run']}` makes them again, `--follow-up` reads what one left unread",
            file=sys.stderr)
        return 1
    if not_ok:
        say(f"{len(not_ok)} call(s) not OK: the gate counts `review` as not run until `--resume {rows[0]['run']}` makes "
            "them again, `--follow-up` reads what one left unread, or a later run covers these commits (D-059, D-109, "
            "D-256)", file=sys.stderr)
        return 1
    return 0


def _follow_up(args):
    """`own review --follow-up RUN` (T-111, D-207): the calls that complete a run's unread files; counts, statuses and
    tokens out. With `--plan`, the files, their size, the prompt's instruction lines and the measured figure."""
    if args.packages:
        say("fuguhiki: --packages takes --range, not --follow-up", file=sys.stderr)
        return 2
    try:
        st, prof = _profile_of(args)
        if args.plan:
            rows, calls, _ = review.follow_up_plan(st, prof, args.follow_up, args.model)
            first = rows[0]
            system_prompt = review.load_pack(prof, review.pack_of(first))[0]
            span = review.span_of(first)
            say(f"{prof.name} run {args.follow_up} ({span}, {len(first['commits'])} commit(s), {first['model']}): "
                  f"{len(calls)} follow-up call(s)")
            for call in calls:
                files = "; ".join(f"{path} {call['lines'][path]:,} lines" for path in call["skipped"])
                floor_tokens = round(call["bytes"] / 1000 * review.TOKENS_PER_KB)
                say(f"  call {call['part']}: {files}; {call['bytes'] / 1000:.0f} KB to read, ~{floor_tokens:,} "
                      f"tokens once read; prompt ~{review.prompt_tokens(call, system_prompt):,} tokens")
                for line in _without_diff(call["prompt"]):
                    say(f"    | {line}")
            say("  " + review.size_line(review.measured(st, args.model, kind="follow-up"), len(calls),
                                          args.model))
            return 0
        rows = review.follow_up(st, prof, args.follow_up, args.model, timeout=args.timeout,
                                progress=_Lines(st, prof, "follow-up call"))
    except (store.StoreError, profile.ProfileError, review.ReviewError, gitrange.GitError,
            sandbox.SandboxError) as exc:
        say(f"fuguhiki: {exc}", file=sys.stderr)
        return 2
    say(f"{prof.name} run {args.follow_up}: {len(rows)} follow-up call(s); {_total(rows)}")
    not_ok = [r for r in rows if r["status"] != invoke.OK]
    if not_ok:
        say(f"{len(not_ok)} follow-up call(s) not OK: the run's commits stay not OK in the gate (D-109, D-207)",
              file=sys.stderr)
    return max(1 if not_ok else 0, _settle_after(st, prof))


def _entry_points(args):
    """`own review --entry-points` (T-113, D-208): one call over the profile's entry points at --pin; counts, status
    and tokens out. With `--plan`, the files, their size, the prompt and the measured figure; nothing is called."""
    if args.packages:
        say("fuguhiki: --packages takes --range, not --entry-points", file=sys.stderr)
        return 2
    try:
        st, prof = _profile_of(args)
        if args.plan:
            head, call = review.entry_points_plan(prof, args.pin)
            system_prompt = review.load_pack(prof)[0]
            floor_tokens = round(call["bytes"] / 1000 * review.TOKENS_PER_KB)
            say(f"{prof.name} entry points at {head[:12]}: 1 call, {len(call['files'])} file(s), "
                  f"{sum(call['lines'].values()):,} lines, {call['bytes'] / 1000:.0f} KB to read, ~{floor_tokens:,} "
                  f"tokens once read; prompt ~{review.prompt_tokens(call, system_prompt):,} tokens; covers no commit")
            for sink, sites in call["sinks"]:
                say(f"  sink {sink['text']!r}{' under ' + sink['under'] if sink['under'] else ''}: "
                      f"{sum(map(len, sites.values())):,} call site(s) in {len(sites)} file(s)")
            if call["sinks"]:
                say(f"  files beside the entry points: {len(call['files']) - len(prof.entry_points)}")
            for line in call["prompt"].split("\n"):
                say(f"    | {line}")
            say("  " + review.size_line(review.measured(st, args.model, kind="entry-points"), 1, args.model,
                                        review.price(st, prof.name, args.model, [review.ENTRY_LINE], "range")))
            return 0
        row = review.run_entry_points(st, prof, args.pin, args.model, timeout=args.timeout)
    except (store.StoreError, profile.ProfileError, review.ReviewError, gitrange.GitError,
            sandbox.SandboxError) as exc:
        say(f"fuguhiki: {exc}", file=sys.stderr)
        return 2
    counts = ", ".join(f"{k} {v}" for k, v in (row.get("findings") or {}).items() if v) or "no finding"
    say(f"{prof.name} entry points at {row['head'][:12]}: {row['status']} {row['verdict'] or '-'}; {counts}; "
          f"{row.get('tool_calls', 0)} tool calls, {row.get('reads_outside', 0)} outside the copy; "
          f"{invoke.token_line(row.get('tokens'))}")
    _withheld(st, prof, row, indent="  ")
    if row["status"] != invoke.OK:
        say(f"the entry-points call is {row['status']}: {'; '.join(row.get('reasons') or [])}", file=sys.stderr)
        return 1
    return 0


def _review(args):
    """`own review`: the reviewer over a range, a whole tree or a part of one; counts, statuses and tokens out, never finding text
    (D-065)."""
    if args.limit is not None and (args.limit < 1 or args.plan or args.packages or args.follow_up or args.entry_points):
        say("fuguhiki: --limit takes a number above 0, and --range, --whole, --files, --unread or --resume without --plan or "
            "--packages",
            file=sys.stderr)
        return 2
    if args.pack and not args.files:
        say("fuguhiki: --pack takes --files; a run of --resume or --follow-up keeps the pack it began with (D-262)", file=sys.stderr)
        return 2
    if args.follow_up or args.entry_points or args.resume:
        if not invoke.is_full_model_id(args.model):
            say(f"fuguhiki: --model must be a full id such as claude-sonnet-5-5, not {args.model!r}",
                  file=sys.stderr)
            return 2
        return _follow_up(args) if args.follow_up else _resume(args) if args.resume else _entry_points(args)
    span = _span_of(args)
    if span is None:
        return 2
    base, head = span
    if not invoke.is_full_model_id(args.model):
        say(f"fuguhiki: --model must be a full id such as claude-sonnet-5-5, not {args.model!r}", file=sys.stderr)
        return 2
    if args.packages:
        return _packages(args, base, head)
    try:
        st, prof = _profile_of(args)
        files, since = args.files or (), None
        if args.unread:
            bases = stamp.unread(st, prof, args.pin)
            files, since = list(bases), {path: commit for path, commit in bases.items() if commit}
        if args.plan:
            _review_plan(prof, base, head, st, args.model, files, args.pack, since)
            return 0
        lines = _Lines(st, prof, limit=args.limit)
        rows = review.run(st, prof, base, head, args.model, timeout=args.timeout, progress=lines, files=files, pack=args.pack,
                          since=since)
    except (store.StoreError, profile.ProfileError, review.ReviewError, gitrange.GitError,
            sandbox.SandboxError) as exc:
        say(f"fuguhiki: {exc}", file=sys.stderr)
        return 2
    return max(_say_rows(prof, rows, _span(base, head, files, since), lines), _settle_after(st, prof))


def _reader_notes(notes):
    for note, n in sorted(notes.items()):
        say(f"  not read, {n}: {note}")


def _packages(args, base, head, claude="claude", wrap=None):
    """`own review --packages` (D-195): the added-package reader over a range. Counts, statuses, tokens and finding
    ids out, never a package's name or a finding's text (D-065). 0 every file of every added package read and nothing
    found, 1 a package flagged or not read, 2 could not run, 3 none flagged, and something not read or remarked on (D-245)."""
    if base is None:
        say("fuguhiki: --packages reads what a range adds; use --range, not --whole (D-195)", file=sys.stderr)
        return 2
    try:
        st, prof = _profile_of(args)
        if args.plan:
            todo, before, notes = reader.plan(st, prof, base, head)
            by = collections.Counter(p.registry for p in todo)
            say(f"{prof.name} {_span(base, head)}: {len(todo)} package(s) to read, one call each "
                  f"({', '.join(f'{r} {n}' for r, n in sorted(by.items())) or 'none'}); {before.count} read before; "
                  f"{sum(notes.values())} not read")
            _reader_notes(notes)
            m = review.measured(st, args.model, log=reader.LOG)
            say("  " + (review.size_line(m, len(todo), args.model) if m else
                          f"no logged reader call of {args.model}: the size is unknown until one is logged (D-191)"))
            return 0
        rows, before, notes = reader.run(st, prof, base, head, args.model, timeout=args.timeout, claude=claude,
                                          **({"wrap": wrap} if wrap else {}))
    except (store.StoreError, profile.ProfileError, reader.ReaderError, review.ReviewError, gitrange.GitError,
            sandbox.SandboxError) as exc:
        say(f"fuguhiki: {exc}", file=sys.stderr)
        return 2
    total = None
    for row in rows:
        total = invoke.add_tokens(total, row.get("tokens"))
        if row["status"] == reader.NOT_READ:
            say(f"  package {row['part']}/{row['parts']} {row['registry']}: NOT READ ({row['why'].split(':')[0]})")
            continue
        say(f"  package {row['part']}/{row['parts']} {row['registry']}: {_reading(row)}; {row['tool_calls']} tool calls, "
              f"{row['reads_outside']} outside the copy; {invoke.token_line(row.get('tokens'))}")
        for reason in row["reasons"]:
            say(f"    {reason}")
    _reader_notes(notes)
    flagged = sum(1 for r in rows if r["flagged"])
    unread = sum(1 for r in rows if r["status"] != invoke.OK and not r["flagged"])
    clear = [r for r in rows if r["status"] == invoke.OK and not r["flagged"]]
    part, remarks = sum(1 for r in clear if not r["complete"]), sum(1 for r in clear if r["quoted"])
    say(f"{prof.name} {_span(base, head)}: {len(rows)} package(s), {flagged} flagged, {unread} not read, {part} read in part, "
          f"{remarks} with a remark; {before.count} read before: {before.part} in part, {before.remarks} with a remark, "
          f"{before.flagged} with an open finding; {invoke.token_line(total)}")
    if flagged or unread or before.flagged:
        return 1
    if part or remarks or before.part or before.remarks or notes:
        say("  none flagged; not everything was read, or a remark is left to look at (exit 3)")
        return 3
    return 0


def _reading(row):
    """What one package's call came to, as counts. "nothing found" never stands without how much was read (D-245)."""
    if row["flagged"]:
        return f"{row['status']} {row['verdict']}; FLAGGED{' (stop, D-193)' * row['stop']}, finding {row['finding_id']}"
    said = f"{row['status']} {row['verdict']}"
    if row["status"] == invoke.OK:
        said = f"not flagged, {row['quoted']} remark(s) in {row['raw']}" if row["quoted"] else "nothing found"
    if row["complete"]:
        return f"{said}; all {row['files']} file(s) read"
    more = [f"{row[key]} {words}" for key, words in (
        ("part_read", "in part"), ("binary", "not text, so that nobody checked them"), ("missing", "left out of the copy"),
        ("others", "in other archives of the version"), ("first_unread", "not read whole with a name that often runs first"))
            if row[key]]
    return ", ".join([f"{said}; {row['whole']} of {row['files']} file(s) read whole", *more])


def _fast(args):
    """`own fast`: 0 pass, 1 blocked (each hit printed), 2 could not run; `own fast accept`: 0 recorded, 2 refused;
    `own fast stats`: the run log's counts (D-166)."""
    st, started = None, None
    try:
        st = store.Store(args.store or store.default_root())
        if args.action == "stats":
            return _fast_stats(st, args.days)
        if args.action == "accept":
            if bool(args.package) == bool(args.secret) or not args.reason:
                say("fuguhiki: `own fast accept` needs one of --package or --secret, and --reason", file=sys.stderr)
                return 2
            if args.package:
                st.accept_fast("package", args.package, args.reason)
                say(f"fast: package {args.package} accepted")
                return 0
            repo_key, hits = fast.staged_secrets(args.repo)
            values = sorted({h.value for h in hits if h.key == args.secret})
            if not values:
                say(f"fast: could not accept: nothing staged in {args.repo} matches {args.secret}; a secret is "
                      "accepted with its file staged, in its own repo (D-165)", file=sys.stderr)
                return 2
            for value in values:
                st.accept_fast("secret", args.secret, args.reason, repo=repo_key, value=value)
            say(f"fast: secret {args.secret} accepted in this repo, {len(values)} staged value(s)")
            return 0
        if args.fetch_datadog:
            source = fast.fetch_datadog(st.root.parent / "cache" / "datadog")
            say(f"fast: Datadog dataset at {source['commit'][:12]}: " + ", ".join(
                f"{d} {f['names']} names" for d, f in source["files"].items()))
            return 0
        if args.fetch_lists or args.refresh:
            source = fast.fetch_lists(st.root.parent / "cache" / "names")
            say(f"fast: top names fetched {source['fetched']}: PyPI {source[fast.PYPI]['names']} (list of "
                  f"{source[fast.PYPI]['last_update']}), npm {source[fast.NPM]['names']}")
        if args.refresh:   # D-170: every list the pass reads, by hand
            source = fast.fetch_datadog(st.root.parent / "cache" / "datadog")
            say(f"fast: Datadog dataset at {source['commit'][:12]}: " + ", ".join(
                f"{d} {f['names']} names" for d, f in source["files"].items()))
            dates = fast.fetch_osv(st.root.parent / "cache" / "osv")
            say("fast: OSV databases: " + ", ".join(f"{e} {d}" for e, d in sorted(dates.items())))
        if args.fetch_lists or args.refresh:
            return 0
        started = time.monotonic()
        cache = st.fast_cache()
        known = len(cache)   # the cache only gains entries; most commits add none and leave the file alone
        try:
            scoped, legacy = st.secret_accepts()
            result = fast.run(args.repo, st.fast_accepts(), cache=cache, slow=args.slow,
                              secrets_accepted=scoped, legacy=legacy,
                              osv_cache=st.root.parent / "cache" / "osv",
                              datadog_cache=st.root.parent / "cache" / "datadog",
                              lists_cache=st.root.parent / "cache" / "names")
        finally:
            if len(cache) != known:
                st.save_fast_cache(cache)
    except (store.StoreError, fast.FastError, gitrange.GitError) as exc:
        say(f"fast: could not run: {exc}", file=sys.stderr)
        if started is not None:
            _log_fast(st, {"repo": str(pathlib.Path(args.repo).resolve()), "exit": 2,
                           "seconds": round(time.monotonic() - started, 3), "error": fast.error_kind(str(exc))})
        return 2
    for hit in result.hits:
        state = f"accepted ({hit.accepted})" if hit.accepted else "BLOCKS" if hit.blocks else "note"
        say(f"fast: {state}: {hit.text}  [{hit.key}]", file=sys.stderr if hit.blocks and not hit.accepted else
              sys.stdout)
    for note in result.notes:
        say(f"fast: note: {note}")
    times = ", ".join(f"{k} {v:.2f}" for k, v in result.times.items())
    blocked = result.blocked
    say(f"fast: {'blocked by ' + str(len(blocked)) + ' hit(s)' if blocked else 'pass'} in "
          f"{sum(result.times.values()):.2f} s ({times}; {result.lookups} registry lookup(s))")
    if blocked:
        say("fast: after a look, `own fast accept --package|--secret KEY --reason TEXT` lets a hit pass (D-126)",
              file=sys.stderr)
    code = 1 if blocked else 0
    _log_fast(st, {"repo": result.repo, "exit": code, "seconds": round(time.monotonic() - started, 3),
                   "hits": dict(collections.Counter(h.check for h in result.hits)), "blocked": len(blocked),
                   "accepted": sum(1 for h in result.hits if h.accepted), "lookups": result.lookups})
    return code


def _log_fast(st, row):
    """One line in the run log (D-166); a log that cannot be written is said, and leaves the pass's exit alone."""
    try:
        st.log_fast({"when": store._now(), **row})
    except OSError as exc:
        say(f"fast: note: the run log was not written: {exc}", file=sys.stderr)


def _quantile(values, q):
    ordered = sorted(values)
    return ordered[round(q * (len(ordered) - 1))]


def _fast_stats(st, days):
    """Per repo and in all, over the last `days`: passes, blocked, accepted hits, exit 2 by kind, p50 and p95
    seconds (D-166)."""
    since = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)).strftime(
        "%Y-%m-%dT%H:%M:%SZ")
    rows = st.fast_runs(since)
    if not rows:
        say(f"fast: no pass logged in the last {days} day(s)")
        return 0
    by_repo = collections.defaultdict(list)
    for row in rows:
        by_repo[row["repo"]].append(row)
    say(f"fast: the last {days} day(s), {len(by_repo)} repo(s)")
    say(f"{'repo':<32} {'runs':>5} {'blocked':>7} {'accepted':>8} {'exit 2':>6} {'p50 s':>6} {'p95 s':>6}  "
          "exit 2 by kind")
    for name, group in sorted(by_repo.items(), key=lambda kv: (-len(kv[1]), kv[0])) + [("all", rows)]:
        kinds = collections.Counter(r.get("error", "other") for r in group if r["exit"] == 2)
        seconds = [r["seconds"] for r in group]
        label = name if name == "all" else pathlib.Path(name).name
        say(f"{label[:32]:<32} {len(group):>5} {sum(1 for r in group if r['exit'] == 1):>7} "
              f"{sum(r.get('accepted', 0) for r in group):>8} {sum(kinds.values()):>6} "
              f"{_quantile(seconds, 0.5):>6.2f} {_quantile(seconds, 0.95):>6.2f}  "
              + ", ".join(f"{k} {n}" for k, n in sorted(kinds.items())))
    return 0


def _stamp(args):
    """`own gate`, `own stamp`, `own stamp verify`: 0 passes, 1 does not (each reason printed), 2 a usage error."""
    verifying = args.own_command == "stamp" and args.action == "verify"
    if verifying and not args.repo or not verifying and not args.profile:
        say("fuguhiki: `own stamp verify` needs --repo; `own gate` and `own stamp` need --profile", file=sys.stderr)
        return 2
    try:
        st = store.Store(args.store or store.default_root())
        if verifying:
            if not (pathlib.Path(args.repo) / ".git").exists():
                say(f"fuguhiki: {args.repo} is not a git repository", file=sys.stderr)
                return 2
            reasons = stamp.verify(st, args.repo)
            for reason in reasons:
                say(f"stamp: {reason}", file=sys.stderr)
            say(f"stamp: {'does not hold' if reasons else 'holds'} ({args.repo})")
            return 1 if reasons else 0
        prof = {p.name: p for p in st.profiles()}.get(args.profile)
        if prof is None:
            raise store.StoreError(f"no profile {args.profile!r} in {st.root / 'profiles'}")
        if args.own_command == "gate":
            sha, unmet, _ = stamp.gate(st, prof, args.pin)
            for line in unmet:
                say(f"gate: {line}", file=sys.stderr)
            say(f"{prof.name} at {sha[:12]}: gate {'not met' if unmet else 'met'}")
            return 1 if unmet else 0
        print(stamp.make(st, prof, args.pin, waits=args.waits), end="")
        return 0
    except stamp.StampError as exc:
        say(f"fuguhiki: {exc}", file=sys.stderr)
        return 1
    except (store.StoreError, profile.ProfileError, review.ReviewError) as exc:
        say(f"fuguhiki: {exc}", file=sys.stderr)
        return 2


def _sweep(args, claude="claude", wrap=None):
    """`own sweep` (D-115): the floor over the fleet, the review plan with tokens, and with --review the reviews that
    fit the budget. Counts, statuses and tokens out, never finding text (D-065). 0 all OK (a deferred range included),
    1 something to look at, 2 a usage error."""
    if args.review and not invoke.is_full_model_id(args.model or ""):
        say(f"fuguhiki: --review needs --model with a full id such as claude-sonnet-5-5, not {args.model!r}",
              file=sys.stderr)
        return 2
    try:
        st = store.Store(args.store or store.default_root())
        profiles = sweep.fleet(st)
    except (store.StoreError, profile.ProfileError) as exc:
        say(f"fuguhiki: {exc}", file=sys.stderr)
        return 2
    unknown = sorted(set(args.retry) - {p.name for p in profiles})
    if not profiles or unknown:
        why = f"--retry names no fleet profile: {', '.join(unknown)}" if unknown else "no profile has sweep = true"
        say(f"fuguhiki: {why}", file=sys.stderr)
        return 2
    say(f"sweep: {len(profiles)} profile(s), most exposed first: {', '.join(p.name for p in profiles)}")
    rc = 0
    for prof in profiles:
        try:
            rc = max(rc, _floor_report(prof, floor.sweep(st, prof, prof.pin)))
        except (store.StoreError, floor.FloorError) as exc:
            say(f"{prof.name}: floor could not start: {exc}", file=sys.stderr)
            rc = 1
    say("review plan:")
    items = []
    for prof in profiles:
        try:
            items.append(sweep.plan(st, prof, args.model))
        except (sweep.SweepError, review.ReviewError, gitrange.GitError) as exc:
            say(f"  {prof.name}: cannot plan: {exc}", file=sys.stderr)
            rc = 1
            continue
        say(f"  {sweep.summary_line(items[-1])}")
        item = items[-1]
        if item.uncovered and not item.note and item.base is not None:
            try:
                todo, before, notes = reader.plan(st, prof, item.base, item.head)
            except (reader.ReaderError, review.ReviewError, gitrange.GitError) as exc:
                say(f"  {prof.name}: cannot list the added packages: {exc}", file=sys.stderr)
                rc = 1
                continue
            if todo or notes:
                say(f"    added packages: {len(todo)} to read, {before.count} read before, {sum(notes.values())} not read "
                      f"(`own review --packages --range {item.base[:12]}..{item.head[:12]}`, D-195)")
    todo = [i for i in items if i.uncovered and not i.note]
    planned = sum(i.estimate for i in todo)
    later = "" if args.review else " (nothing called: --review --model ID runs it, on the owner's go)"
    say(f"planned: ~{planned:,} tokens in over {sum(i.calls for i in todo)} call(s); budget {args.budget:,}{later}")
    if not args.review:
        return rc
    try:
        with store.calls_alone(st.root, "a sweep"):
            spent, results = sweep.review_part(st, items, args.model, args.budget, args.retry, args.timeout,
                                               claude=claude, **({"wrap": wrap} if wrap else {}))
    except (review.ReviewError, gitrange.GitError, sandbox.SandboxError, store.StoreError) as exc:
        say(f"fuguhiki: {exc}", file=sys.stderr)
        return 2
    for item, outcome, rows in results:
        if outcome != "ran":
            say(f"  {item.prof.name}: {outcome}", file=sys.stderr if outcome in sweep.NOT_OK else sys.stdout)
            continue
        statuses = ", ".join(f"{r['status']} {r['verdict'] or '-'}" for r in rows)
        found = sum(sum((r.get("findings") or {}).values()) for r in rows)
        say(f"  {item.prof.name}: {len(rows)} call(s): {statuses}; {found} finding(s); "
              f"{sum(sweep.tokens_in(r.get('tokens')) for r in rows):,} tokens in")
    say(f"spent: {spent:,} of {args.budget:,} tokens in")
    return max(rc, 1 if sweep.failed(results) else 0)


def _own(args):
    """`own status`: the store's per-project counts, as text or as the `--json` contract (D-066)."""
    if args.own_command == "floor":
        return _floor(args)
    if args.own_command == "sweep":
        return _sweep(args)
    if args.own_command == "review":
        return _review(args)
    if args.own_command == "fuzz":
        return _fuzz(args)
    if args.own_command == "fast":
        return _fast(args)
    if args.own_command in ("gate", "stamp"):
        return _stamp(args)
    if args.own_command == "mark":
        return _mark(args)
    if args.own_command == "settle":
        return _settle(args)
    if args.own_command == "show":
        return _show(args)
    if args.own_command == "check":
        return _check(args)
    if args.own_command == "letter":
        return _letter(args)
    try:
        st = store.Store(args.store or store.default_root())
        data = status.status(st)
    except (store.StoreError, profile.ProfileError) as exc:
        say(f"fuguhiki: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(data, indent=1))
    else:
        for p in data["projects"]:
            opened = ", ".join(f"{k} {v}" for k, v in p["open"].items() if v) or "none open"
            answered = ", ".join(f"{k} {v}" for k, v in p["answers"].items() if v)
            say(f"{p['name']}: {opened}; accepted {p['accepted']}; last sweep {p['last_sweep'] or 'never'}"
                  f"{'; answers ' + answered if answered else ''}{'; RELEASE BLOCKED' if p['release_blocked'] else ''}")
        answers = sum(sum(p["answers"].values()) for p in data["projects"])
        real = sum(p["answers"]["real"] for p in data["projects"])
        say(f"answers from the projects (D-154): {real} real of {answers}")
    return 0


def _settle(args):
    """`own settle`: what the reviews already made say of the repaired findings (T-217, D-274). Ids, counts and runs out."""
    try:
        st, prof = _profile_of(args)
        done = settle.settle(st, prof, write=not args.dry_run)
        _say_settled(prof, done, st.findings(prof.name), args.dry_run)
    except (store.StoreError, profile.ProfileError, review.ReviewError, gitrange.GitError) as exc:
        say(f"fuguhiki: {exc}", file=sys.stderr)
        return 2
    return 0


def _settle_after(st, prof):
    """The same at the end of a review, which may have answered some; no line when no open finding has a known repair."""
    try:
        done = settle.settle(st, prof)
        if done.closed or done.by_hand or done.again or done.left:
            _say_settled(prof, done, st.findings(prof.name))
    except (store.StoreError, review.ReviewError, gitrange.GitError) as exc:
        say(f"fuguhiki: the review is stored, its repaired findings are not looked at: {exc}; `own settle --profile {prof.name}` "
            "does it again", file=sys.stderr)
        return 2
    return 0


def _say_settled(prof, done, rows, dry_run=False):
    severity = {row["id"]: row["severity"] for row in rows}

    def counted(ids):
        counts = collections.Counter(severity[fid] for fid in ids)
        return ", ".join(f"{s} {counts[s]}" for s in reversed(store.SEVERITIES) if counts[s])

    def named(answered):
        return ", ".join(f"{fid[:store.SHORT]} (run {run})" for fid, run in answered.items())

    total = len(done.closed) + len(done.by_hand) + len(done.again) + len(done.left)
    say(f"{prof.name}: {total} open finding(s) with a known repair; {len(done.closed)} {'would be' if dry_run else 'are'} closed, "
        f"a later review did not report them again (D-274){': ' + counted(done.closed) if done.closed else ''}")
    for run, count in collections.Counter(done.closed.values()).items():
        say(f"  {count} by run {run}")
    if done.by_hand:
        say(f"  {len(done.by_hand)} not reported again and still open, for a HIGH one's repair is read by hand too: {named(done.by_hand)}")
    if done.again:
        say(f"  {len(done.again)} reported after the repair, still open: {named(done.again)}")
    if done.left:
        say(f"  {len(done.left)} that no review answers yet ({counted(done.left)})")


def _show(args):
    """`own show`: a project's open findings with their text, for the terminal of whoever fixes them (D-260). The text is a
    stranger's: every line goes through `terminal.say`. The worst kind first, in it file by file."""
    try:
        st, prof = _profile_of(args)
        rows = [row for row in st.findings(prof.name) if row["status"] == "open"]
    except (store.StoreError, profile.ProfileError) as exc:
        say(f"fuguhiki: {exc}", file=sys.stderr)
        return 2
    kinds = collections.defaultdict(list)
    for row in rows:
        kinds[(row.get("detail") or {}).get("category") or row["check"]].append(row)
    counts = collections.Counter(row["severity"] for row in rows)
    say(f"{prof.name}: {len(rows)} open" + (f" ({', '.join(f'{s} {counts[s]}' for s in reversed(store.SEVERITIES) if counts[s])}) in "
                                            f"{len(kinds)} kind(s)" if rows else ""))
    if repaired := sum(1 for row in rows if row.get("fixed_in")):
        say(f"  {repaired} of them are repaired, says the project, and stay open until the repair is read")
    worst = store.SEVERITIES.index
    for kind, of_kind in sorted(kinds.items(), key=lambda item: (-max(worst(r["severity"]) for r in item[1]), -len(item[1]), item[0])):
        say("", f"{kind}: {len(of_kind)}")
        for file, of_file in itertools.groupby(sorted(of_kind, key=lambda r: (r["file"], -worst(r["severity"]), r["id"])),
                                               key=lambda r: r["file"]):
            say(f"  {file}")
            for row in of_file:
                _show_one(row, args.full)
    return 0


def _show_one(row, full):
    detail = row.get("detail") or {}
    quote = row["lines"] if full else [row["lines"][0] if len(row["lines"][0]) <= 100 else row["lines"][0][:97] + "..."]
    say(f"    {row['id']} {row['severity']:<8} {quote[0]}", *(" " * 30 + line for line in quote[1:]))
    if row.get("verdict"):
        say(f"      answered {row['verdict']}: {row.get('verdict_reason') or 'no reason given'}")
    for note in check.notes(row)[-1:]:   # the newest second look (D-267)
        worth = f" {note['severity']}" if note["verdict"] == check.REAL else ""
        say(f"      second look: {note['verdict']}{worth}" + (f" at {note['head'][:12]}" if note["head"] else ""))
        if full:
            say(f"        {note['file']}: {note['line']}", f"        {note['reason']}")
    if full:
        if detail.get("attacker"):
            say(f"      attacker: {detail['attacker']}")
        say(*("      " + line for line in str(detail.get("explanation") or "").splitlines()), "")


class _Checked(_Lines):
    def made(self, row):
        counts = collections.Counter(row["answers"].values())
        say(f"  call {row['part']}/{row['parts']}: {row['status']}; "
            f"{', '.join(f'{a} {counts[a]}' for a in (check.REAL, check.WRONG, check.UNSURE) if counts[a])}; "
            f"{row['tool_calls']} tool calls, {row['reads_outside']} outside the copy; {invoke.token_line(row['tokens'])}")
        sys.stdout.flush()


def _check(args):
    """`own check`: a second look at findings (T-183, D-267). Ids, answers and counts out, never finding text; `own show`
    has the reasons. 0 when every call ended well, 1 when one did not or findings are left, 2 when it could not start."""
    try:
        st, prof = _profile_of(args)
        if args.plan:
            parts, moved = check.plan(st, prof, args.ids, args.pin)
            system_prompt = check.load_pack(prof)[0]
            say(f"{prof.name}: {len(parts)} call(s) over {sum(len(p.rows) for p in parts)} finding(s); {len(moved)} UNSURE without a call")
            for i, part in enumerate(parts, 1):
                say(f"  call {i}: {len(part.rows)} finding(s) at {part.head[:12]}; prompt "
                    f"~{review.prompt_tokens({'prompt': part.prompt}, system_prompt):,} tokens")
            measured = review.measured(st, args.model, log=check.LOG) or review.measured(st, args.model)
            say("  " + review.size_line(measured, len(parts), args.model))
            return 0
        lines = _Checked(st, prof, limit=args.limit)
        rows, moved = check.run(st, prof, args.model, args.ids, args.pin, timeout=args.timeout, progress=lines)
    except (store.StoreError, profile.ProfileError, review.ReviewError, check.CheckError, gitrange.GitError,
            sandbox.SandboxError) as exc:
        say(f"fuguhiki: {exc}", file=sys.stderr)
        return 2
    for row in rows:
        say(*(f"  {fid} {answer}" for fid, answer in row["answers"].items()))
    say(*(f"  {row['id']} {check.UNSURE}: {why}" for row, why in moved))
    say(f"{prof.name}: {sum(len(row['answers']) for row in rows) + len(moved)} finding(s) answered; {_total(rows)}")
    if lines.stopped:
        say(f"stopped with {lines.calls - len(rows)} call(s) left: {lines.stopped}", file=sys.stderr)
    return 1 if lines.stopped or any(row["status"] != invoke.OK for row in rows) else 0


def _letter(args):
    """`own letter`: the frame of a letter from the store, or a finished one compared with it (D-265). Ids and counts out,
    never finding text."""
    try:
        st, prof = _profile_of(args)
        rows = st.findings(prof.name)
        if args.to:
            letter.write(args.to, letter.frame(prof.name, rows, datetime.date.today().isoformat(), args.to))
            say(f"{args.to}: {len(letter.opened(rows))} open finding(s) of {prof.name} listed; fill in the marked places, then `--check` it")
            return 0
        text = pathlib.Path(args.check).read_text(encoding="utf-8")
    except (store.StoreError, profile.ProfileError, letter.LetterError, OSError, UnicodeDecodeError) as exc:
        say(f"fuguhiki: {exc}", file=sys.stderr)
        return 2
    lacks, closed, empty = letter.check(text, rows)
    for ids, why in ((lacks, "open and not in the letter"), (closed, "note: in the letter and not open")):
        if ids:
            say(f"{why}: {', '.join(ids)}")
    if empty:
        say(f"{empty} marked place(s) not filled in")
    count = len(letter.opened(rows))
    say(f"{args.check}: {count - len(lacks)} of {count} open finding(s) of {prof.name} named")
    return 1 if lacks or empty else 0   # a letter may say of a closed one that it is closed


def _mark(args):
    """`own mark`: a project's answer to findings it was sent (D-154); ids and the answer out, never finding text."""
    try:
        st, prof = _profile_of(args)
        fixed_in = review._resolve(prof.repo, args.fixed_in) if args.fixed_in else ""
        rows = st.set_verdicts(prof.name, args.fids, args.verdict, args.reason, fixed_in)
    except (store.StoreError, profile.ProfileError, review.ReviewError, gitrange.GitError) as exc:
        say(f"fuguhiki: {exc}", file=sys.stderr)
        return 2
    say(*(f"{prof.name} {row['id']}: {row['verdict']}; status {row['status']}" for row in rows))
    return 0
