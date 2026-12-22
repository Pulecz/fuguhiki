"""The gate and the stamp (T-033, D-113; D-059, D-065): no release without one.

The gate says whether a project may be stamped at a pin: the last floor sweep is at the pin with every check run,
every commit reachable from the pin is covered OK by the reviewer on the release model (D-171, D-228), and no finding
is open at any severity. The stamp is a few `key = value` lines (counts and versions only, never a finding) closed by
`mac`, an HMAC-SHA256 keyed by a secret in the private store, so only the owner's machine can make or check one. The
project commits it alone as `.auditer-stamp`; `verify` reads it from the repo's git objects and holds it against the
store's copy, and lets later commits touch only the stamp and `.release-check`, the rulings that release-check (the
`release/` folder of llm_slop_rules) reads.
"""
import datetime
import hashlib
import hmac
import os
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
    coverage = st.review_coverage(prof.name, model=RELEASE_MODEL)
    missing = [c for c in commits if c not in reviewed]
    other = [c for c in commits if c in reviewed and c not in coverage]
    not_ok = [c for c in commits if coverage.get(c, "OK") != "OK"]
    if missing:
        unmet.append(f"{len(missing)} of {len(commits)} commit(s) never reviewed: run `own review --whole --pin`")
    if other:
        unmet.append(f"{len(other)} of {len(commits)} commit(s) not reviewed on {RELEASE_MODEL} (D-228): run "
                     f"`own review --whole --pin --model {RELEASE_MODEL}`")
    if not_ok:
        unmet.append(f"{len(not_ok)} commit(s) whose latest review is not OK")
    rows = st.findings(prof.name)
    open_by = {s: sum(1 for r in rows if r["status"] == "open" and r["severity"] == s) for s in store.SEVERITIES}
    if any(open_by.values()):
        counts = ", ".join(f"{s} {n}" for s, n in open_by.items() if n)
        unmet.append(f"open findings: {counts}; each is fixed or accepted with a written reason (D-113)")
    tools = ", ".join(f"{t} {c.get('version')}" for t, c in sorted(sweep.get("checks", {}).items()))
    facts = {"floor": tools, "review": _review_fact(st, prof.name, sha, len(commits)),
             "fixed": sum(1 for r in rows if r["status"] == "fixed"),
             "accepted": sum(1 for r in rows if r["status"] == "accepted"),
             "open": sum(open_by.values())}
    return sha, unmet, facts


def _review_fact(st, name, sha, commits):
    """What the reviewer saw, from the latest whole-tree run on the release model at the pin, else the commit count
    alone."""
    rows = [r for r in st.reviews(name) if r.get("whole") and r["head"] == sha and r.get("model") == RELEASE_MODEL]
    if not rows:
        return f"{commits} commits by range runs"
    run = [r for r in rows if r["run"] == rows[-1]["run"] and not r.get("follow_up")]   # a follow-up shows no diff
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
    later = _git(repo, "rev-list", f"{sha}..HEAD").stdout.decode().split()
    for commit in later:
        names = _git(repo, "diff-tree", "-r", "-m", "--root", "--no-commit-id", "--name-only", "-z", commit)
        touched = {n.decode(errors="replace") for n in names.stdout.split(b"\0") if n}
        if touched - set(AFTER):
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
