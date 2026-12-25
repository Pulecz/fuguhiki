"""The gate and the stamp (T-033, D-113; D-059, D-065): no release without one.

The gate says whether a project may be stamped at a pin: the last floor sweep is at the pin with every check run,
every commit reachable from the pin is covered OK by the reviewer on the release model (D-171, D-228), and no finding
is open at any severity. The stamp is a few `key = value` lines (counts and versions only, never a finding) closed by
`mac`, an HMAC-SHA256 keyed by a secret in the private store, so only the owner's machine can make or check one. The
project commits it alone as `.auditer-stamp`; `verify` reads it from the repo's git objects and holds it against the
store's copy, and lets later commits touch only the stamp and `.release-check`, the rulings that release-check (the
`release/` folder of llm_slop_rules) reads.
"""
import collections
import dataclasses
import datetime
import hashlib
import hmac
import itertools
import os
import pathlib
import secrets
import subprocess
import tomllib

from fuguhiki import __version__, gitrange
from fuguhiki.own import floor, profile, review, store

FORMAT = 1
FILE = ".auditer-stamp"
AFTER = (FILE, ".release-check")   # all a commit after the stamped one may touch (D-113)
KEYS = ("format", "fuguhiki", "date", "project", "commit", "floor", "review", "fixed", "accepted", "open", "mac")
RELEASE_MODEL = "claude-opus-5-6"   # the only reviewer whose runs the gate counts (D-171, D-228)


class StampError(RuntimeError):
    """A stamp cannot be made or read as asked (a gate not met, no key, a malformed stamp)."""


def _git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], env=gitrange.git_env(), capture_output=True,
                          stdin=subprocess.DEVNULL, check=False)


def _unread_bases(st, prof):
    """{run: its old commit}, for each range review on the release model that starts from another history and whose old
    commit was not read itself (D-257). Such a run lists every commit of the new history as covered, and the reviewer
    saw only what differs from the old one."""
    apart = {r["run"]: r["base"] for r in st.reviews(prof.name)
             if r.get("model") == RELEASE_MODEL and r.get("base") and not r.get("whole")}
    ends = {r["run"]: r["head"] for r in st.reviews(prof.name) if r["run"] in apart}
    apart = {run: base for run, base in apart.items()
             if _git(prof.repo, "merge-base", "--is-ancestor", base, ends[run]).returncode != 0}
    while apart:   # a history can be rewritten twice: a base read by way of another read base counts too
        coverage = st.review_coverage(prof.name, model=RELEASE_MODEL, unread=apart)
        still = {run: base for run, base in apart.items() if not _read(prof.repo, base, coverage)}
        if len(still) == len(apart):
            break
        apart = still
    return apart


def _read(repo, commit, coverage):
    """Is `commit` in the repo, and it and every commit before it covered OK?"""
    listed = _git(repo, "rev-list", "--end-of-options", commit)
    return listed.returncode == 0 and all(coverage.get(c) == "OK" for c in listed.stdout.decode().split())


@dataclasses.dataclass
class Parts:
    """What the reads of a project in parts come to, for the tree at a pin."""
    runs: int       # the runs over named files that count
    ranges: int     # the runs over ranges that count
    held: list      # the files that were shown as they are at the pin
    unheld: list    # those a whole read would show and no read held at all
    changed: list   # those that were read and are different now
    since: list     # the commits at which those were read, the oldest first
    broken: dict    # {run: status} of the runs without a full answer over files that are still to be read

    def complete(self):
        return not self.unheld and not self.changed


def _shown(repo, head, files, known):
    """Those of `files`, (path, entry) pairs of the tree at `head`, that a read of them shows: a licence or a binary is left out
    of every call, so no read holds it (D-272). `known` keeps the answers, since they hang on the pair alone."""
    new = [pair for pair in files if pair not in known]
    if new:
        names = set(review.whole_files(repo, head, [path for path, _ in new]))
        known.update({pair: pair[0] in names for pair in new})
    return {pair for pair in files if known[pair]}


def in_parts(st, prof, sha):
    """The tree at `sha` against all that the reviewer on the release model was shown, file by file (T-189, D-261), or None
    when no run was over named files. A whole read and a part show a file as it is at their commit. A range shows what differs
    between its two commits, so its new side is read where the old one was read, or was not there. Counting commits instead
    would pass a file that was read after a line was taken out of it and before the line came back. A read that failed takes back
    what earlier ones, a range too, had read of the same files (D-272)."""
    runs = {}   # {run: (the number of its first row, of its last one, its rows)}
    for number, row in enumerate(st.reviews(prof.name)):
        if row.get("model") == RELEASE_MODEL and review.pack_of(row) is None:
            began, _, rows = runs.get(row["run"], (number, number, []))
            runs[row["run"]] = began, number, [*rows, row]
    if not any(rows[0].get("paths") for _, _, rows in runs.values()):
        return None
    lost, broken, good, known = {}, {}, [], {}   # lost: {(path, entry): the last row of a run that failed over it}
    for run, (began, ended, rows) in runs.items():
        first, status = rows[0], store.run_status(rows)
        paths, tree = first.get("paths"), review.tree_files(prof.repo, first["head"])
        if status == "OK" and tree is not None:
            good.append((began, first, tree))
        elif paths:   # what failed after a file was read takes that read back, as with commits
            broken[run] = status if tree is not None else "its commit is not in this repository", paths
            lost |= {pair: max(ended, lost.get(pair, -1)) for pair in (tree or {}).items() if review.under(pair[0], paths)}
    count, read, ranges, at = 0, set(), [], {}   # read: (path, entry); at: {path: (commit, entry)}
    for began, first, tree in good:
        head, paths, old = first["head"], first.get("paths"), {}
        if not paths and not first.get("whole"):
            old = review.tree_files(prof.repo, first["base"]) if first.get("base") else None
            if old is None:
                continue
        held = {pair for pair in tree.items() if (not paths or review.under(pair[0], paths)) and old.get(pair[0]) != pair[1]
                and lost.get(pair, -1) < began}
        held = _shown(prof.repo, head, held, known)
        if paths or first.get("whole"):
            count, read = count + bool(paths), read | held
            at |= {path: (head, entry) for path, entry in held}
        else:
            ranges.append((old, held))
    size = -1
    while size < len(read):   # a range can start where another one ended
        size = len(read)
        for old, new in ranges:
            read |= {(path, entry) for path, entry in new if path not in old or (path, old[path]) in read}
    here = review.tree_files(prof.repo, sha)
    held = [path for path, entry in here.items() if (path, entry) in read]
    rest = review.whole_files(prof.repo, sha, [path for path, entry in here.items() if (path, entry) not in read])
    changed, order = [path for path in rest if path in at], review.covered(prof.repo, None, sha)
    since = sorted({at[path][0] for path in changed}, key=lambda head: order.index(head) if head in order else -1)
    broken = {run: why for run, (why, paths) in broken.items() if any(review.under(path, paths) for path in rest)}
    return Parts(count, len(ranges), held, [path for path in rest if path not in at], changed, since, broken)


def by_folder(unheld, held):
    """`unheld` as the names to give to `own review --files`: a folder of which nothing was read stands for its files."""
    begun = {str(folder) for path in held for folder in pathlib.PurePosixPath(path).parents}
    names = collections.Counter()
    for path in unheld:
        above = [str(folder) for folder in reversed(pathlib.PurePosixPath(path).parents) if str(folder) != "."]
        names[next((folder for folder in above if folder not in begun), path)] += 1
    return [review.shown(name) + (f" ({n} files)" if n > 1 else "") for name, n in sorted(names.items())]


def gate(st, prof, pin):
    """(commit, unmet, facts): the pin as a full id, every condition not met (empty when the gate passes), and the
    counts the stamp carries."""
    sha = review.resolve_range(prof.repo, None, pin)[1]
    unmet = []
    sweep = st.sweep(prof.name)
    if not sweep:
        unmet.append("no floor sweep: run `own floor --pin` at the pin")
    elif sweep.get("pin") != sha:
        unmet.append(f"the last floor sweep is at {str(sweep.get('pin'))[:12]}, not at the pin {sha[:12]}")
    not_run = sorted(t for t, c in sweep.get("checks", {}).items() if c.get("status") in store.NOT_RUN)
    if not_run:
        unmet.append(f"floor checks that did not run: {', '.join(not_run)}")
    for why in (floor.SAVED_PAGE, floor.TOO_LARGE, floor.UNWRITABLE):     # left out by name or size alone (D-230)
        if count := sweep.get("unread", {}).get(why):
            unmet.append(f"{count} file(s) or page(s) of the tree not scanned: {why}")
    commits = review.covered(prof.repo, None, sha)
    reviewed = st.review_coverage(prof.name)
    unread = _unread_bases(st, prof)
    coverage = st.review_coverage(prof.name, model=RELEASE_MODEL, unread=unread)
    claimed = st.review_coverage(prof.name, model=RELEASE_MODEL)
    missing = [c for c in commits if c not in reviewed]
    other = [c for c in commits if c in reviewed and c not in claimed]
    apart = [c for c in commits if c in claimed and c not in coverage]
    not_ok = [c for c in commits if coverage.get(c, "OK") != "OK"]
    parts = in_parts(st, prof, sha) if missing or other or apart else None
    if parts and parts.complete():
        missing = other = apart = []
    if missing:
        unmet.append(f"{len(missing)} of {len(commits)} commit(s) never reviewed: run `own review --whole --pin`")
    if other:
        unmet.append(f"{len(other)} of {len(commits)} commit(s) not reviewed on {RELEASE_MODEL} (D-228): run "
                     f"`own review --whole --pin --model {RELEASE_MODEL}`")
    if apart:
        bases = ", ".join(sorted({base[:12] for base in unread.values()}))
        unmet.append(f"{len(apart)} of {len(commits)} commit(s) read only as the difference to another history, whose "
                     f"commit was not read itself or is not in this repository ({bases}): run `own review --whole "
                     f"--pin` (D-257)")
    if parts and not parts.complete():
        unmet.append(f"or go on in parts (D-261), {parts.runs} read so far:")
        if parts.unheld:
            unmet.append(f"  {len(parts.unheld)} file(s) that no part held, by the names `own review --files` takes: "
                         + ", ".join(by_folder(parts.unheld, parts.held + parts.changed)))
        if parts.changed:
            ends = [head[:12] for head in (*parts.since, sha)]
            unmet.append(f"  {len(parts.changed)} file(s) changed after they were read: `own review --range` for "
                         + ", ".join(f"{old}..{new}" for old, new in itertools.pairwise(ends)))
        unmet += [f"  the part read by {run} does not count: {status}; `own review --resume {run}` goes on with it"
                  for run, status in parts.broken.items()]
    if not_ok:
        unmet.append(f"{len(not_ok)} commit(s) whose latest review is not OK")
    rows = st.findings(prof.name)
    open_by = {s: sum(1 for r in rows if r["status"] == "open" and r["severity"] == s) for s in store.SEVERITIES}
    if any(open_by.values()):
        counts = ", ".join(f"{s} {n}" for s, n in open_by.items() if n)
        unmet.append(f"open findings: {counts}; each is fixed or accepted with a written reason (D-113)")
    tools = ", ".join(f"{t} {c.get('version')}" for t, c in sorted(sweep.get("checks", {}).items()))
    facts = {"floor": tools, "review": _review_fact(st, prof.name, sha, len(commits), parts),
             "fixed": sum(1 for r in rows if r["status"] == "fixed"),
             "accepted": sum(1 for r in rows if r["status"] == "accepted"),
             "open": sum(open_by.values())}
    return sha, unmet, facts


def _review_fact(st, name, sha, commits, parts=None):
    """What the reviewer saw, from the latest whole-tree run on the release model at the pin, else the commit count
    alone, with the number of runs where the gate needed those over named files."""
    rows = [r for r in st.reviews(name) if r.get("whole") and r["head"] == sha and r.get("model") == RELEASE_MODEL]
    if not rows:
        runs = f"{parts.runs} reads of named files and {parts.ranges} range runs" if parts else "range runs"
        return f"{commits} commits by {runs}"
    # a follow-up shows no diff; of a call made again (D-256) the latest row counts
    run = list({r.get("part", 0): r for r in rows if r["run"] == rows[-1]["run"] and not r.get("follow_up")}.values())
    shown = sum(r.get("files", 0) for r in run)
    unread = "".join(f", {n} {what}" for n, what in ((run[0].get("spikes", 0), "under spikes/ not reviewed"),
                                                     (run[0].get("binaries", 0), "binary not reviewed")) if n)
    return f"{commits} commits, {shown} files shown, {run[0].get('not_shown', 0)} not shown{unread}, {run[0]['model']}"


def key_path(st):
    return st.root / "stamp.key"


def _key(st, create=False):
    path = key_path(st)
    if not path.exists():
        if not create:
            raise StampError(f"no stamp key at {path}: no stamp was made on this machine")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(secrets.token_hex(32) + "\n")
    if os.stat(path).st_mode & 0o077:
        raise StampError(f"{path} is readable by others; it must be 0600")
    return bytes.fromhex(path.read_text().strip())


def _mac(key, body):
    return hmac.new(key, body.encode(), hashlib.sha256).hexdigest()


def stored(st, name, sha):
    return st.root / "stamps" / name / f"{sha}.stamp"


def make(st, prof, pin, today=None):
    """The stamp text for `pin`, written to the store; refused unless the gate passes."""
    sha, unmet, facts = gate(st, prof, pin)
    if unmet:
        raise StampError("the gate is not met:\n  " + "\n  ".join(unmet))
    values = {"format": FORMAT, "fuguhiki": __version__,
              "date": today or datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d"),
              "project": prof.name, "commit": sha, **facts}
    body = "".join(f"{k} = {_toml(values[k])}\n" for k in KEYS[:-1])
    text = body + f'mac = "{_mac(_key(st, create=True), body)}"\n'
    path = stored(st, prof.name, sha)
    for d in (st.root / "stamps", path.parent):
        d.mkdir(mode=0o700, exist_ok=True)
        d.chmod(0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(text)
    return text


def _toml(value):
    return str(value) if isinstance(value, int) else '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


def verify(st, repo):
    """The reasons `repo`'s committed stamp does not hold (empty when it does)."""
    found = _git(repo, "cat-file", "blob", f"HEAD:{FILE}")
    if found.returncode != 0:
        return [f"no {FILE} at HEAD"]
    text = found.stdout.decode(errors="replace")
    try:
        values = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        return [f"{FILE} does not parse: {exc}"]
    if tuple(values) != KEYS or values["format"] != FORMAT or not text.endswith("\n") or "\nmac = " not in text:
        return [f"{FILE} is not a format {FORMAT} stamp"]
    body = text[:text.rindex("mac = ")]
    if not hmac.compare_digest(_mac(_key(st), body), str(values["mac"])):
        return ["the mac does not hold: the stamp was changed or made with another key"]
    reasons = []
    sha = values["commit"]
    copy = stored(st, values["project"], sha) if profile.NAME.fullmatch(str(values["project"])) else None
    if copy is None or not copy.is_file() or copy.read_text() != text:
        reasons.append("the store holds no such stamp")
    if _git(repo, "merge-base", "--is-ancestor", sha, "HEAD").returncode != 0:
        return reasons + [f"the stamped commit {sha[:12]} is not an ancestor of HEAD"]
    later = _git(repo, "rev-list", f"{sha}..HEAD")
    if later.returncode != 0:   # an answer that was cut short names too few commits, or none (D-270)
        return reasons + ["git cannot list the commits after the stamped one"]
    for commit in later.stdout.decode().split():
        names = _git(repo, "diff-tree", gitrange.EVERY_PATH, "-r", "-m", "--root", "--no-commit-id", "--name-only", "-z",
                     commit)
        touched = {n.decode(errors="replace") for n in names.stdout.split(b"\0") if n}
        if names.returncode != 0:
            reasons.append(f"git cannot say what commit {commit[:12]} after the stamped one changes")
        elif touched - set(AFTER):
            reasons.append(f"commit {commit[:12]} after the stamped one changes more than {' and '.join(AFTER)}")
    return reasons


def latest(st, name):
    """{commit, date} of the newest stamp made for `name`, or None."""
    folder = st.root / "stamps" / name
    stamps = sorted(folder.glob("*.stamp"), key=lambda p: p.stat().st_mtime) if folder.is_dir() else []
    if not stamps:
        return None
    values = tomllib.loads(stamps[-1].read_text())
    return {"commit": values["commit"], "date": values["date"]}
