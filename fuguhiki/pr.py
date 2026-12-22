"""A stranger's pull request as units for the upstream mode (T-035, D-136, D-137; public_release_standard:D-043).

`fetch` copies the PR's head and the branch it targets from the remote into a bare mirror fuguhiki owns, never into
the owner's checkout: nothing is checked out, no hook runs (`core.hooksPath=/dev/null`), every object is checked on
arrival (`transfer.fsckObjects`), and only https and file remotes are fetched (`protocol.allow=never` for the rest:
no ssh key, no `ext::` command). The range is merge-base(target, head)..head, one unit per commit (`gitrange`), so the
PR's own commits are reviewed and nothing of the target branch.

`summary` is all a session reads (D-043: no session reads a stranger's PR): per unit its commit id and verdict, the
finding counts by category and severity, the blocking rule ids, the unread count. Never a line the PR wrote: its
subject, its diff and the model's quotes of it stay in the report, written 0600 for the owner.
"""
import collections
import hashlib
import os
import pathlib
import subprocess
import urllib.parse

from fuguhiki import gitrange

SCHEMES = ("https", "file")
HEAD_REF, TARGET_REF = "refs/fuguhiki/pr/head", "refs/fuguhiki/pr/target"
TIMEOUT = 600
CONFIG = ("-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", "protocol.file.allow=always",
          "-c", "core.hooksPath=/dev/null", "-c", "transfer.fsckObjects=true", "-c", "core.fsmonitor=false")
MAX_CALLS = 200
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


class PrError(RuntimeError):
    """The pull request cannot be fetched or its range cannot be formed."""


def _git(cwd, *args):
    try:
        result = subprocess.run(["git", *CONFIG, *args], cwd=cwd, env=gitrange.git_env(), capture_output=True,
                                stdin=subprocess.DEVNULL, timeout=TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise PrError(f"git {args[0]} timed out after {TIMEOUT}s") from exc
    if result.returncode != 0:
        raise PrError(f"git {args[0]} exited {result.returncode}; what it said is in {keep(cwd, result.stderr)}")
    return result.stdout.decode(errors="backslashreplace")


def keep(cwd, said):
    """Write git's message, which the other side may have worded, beside the mirrors for the owner (0600), and return its
    path: a session reads the path, never the message (D-229)."""
    cwd = pathlib.Path(cwd)
    path = (cwd.parent if cwd.name.endswith(".git") else cwd) / "git-stderr.txt"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(said[:1 << 20])
    return path


def within(calls, limit, what="commit(s)"):
    """Raise when a pull request asks for more than `limit` calls: its author chose how many commits it has (D-229)."""
    if calls > limit:
        raise PrError(f"the pull request has {calls:,} {what}, over --max-calls {limit:,}: raise it to read them all")


def check_remote(remote):
    """An https:// or file:// URL; anything else (ssh, scp-like `host:path`, `ext::`, a bare path) is refused."""
    scheme = urllib.parse.urlsplit(remote).scheme
    if scheme not in SCHEMES or remote.startswith("-"):
        raise PrError(f"remote must be an {' or '.join(s + '://' for s in SCHEMES)} URL, got {remote!r}")
    return remote


def check_refs(cwd, ref, target):
    """`ref` a full ref name (refs/pull/N/head, refs/merge-requests/N/head, refs/heads/x), `target` a branch name."""
    if not ref.startswith("refs/") or ref.startswith("-"):
        raise PrError(f"--ref must be a full ref such as refs/pull/7/head, got {ref!r}")
    _git(cwd, "check-ref-format", ref)
    if target.startswith("-"):
        raise PrError(f"--target must be a branch name, got {target!r}")
    _git(cwd, "check-ref-format", "--branch", target)


def mirror_dir(state, remote):
    return pathlib.Path(state) / "pr" / (hashlib.sha256(remote.encode("utf-8")).hexdigest()[:16] + ".git")


def fetch(remote, ref, target, state):
    """(mirror, base, head): the PR's head and the target branch in the mirror, base their merge-base."""
    check_remote(remote)
    mirror = mirror_dir(state, remote)
    if not mirror.is_dir():
        mirror.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        _git(mirror.parent, "init", "--quiet", "--bare", mirror.name)
    check_refs(mirror, ref, target)
    _git(mirror, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head", "--",
         remote, f"+{ref}:{HEAD_REF}", f"+refs/heads/{target}:{TARGET_REF}")
    head = gitrange.resolve(mirror, HEAD_REF)
    try:
        base = _git(mirror, "merge-base", "--", TARGET_REF, HEAD_REF).strip()
    except PrError as exc:
        raise PrError(f"the PR head has no common history with {target}: {exc}") from exc
    if base == head:
        raise PrError(f"the PR head is already in {target}: nothing to review")
    return mirror, base, head


def summary(verdicts, categories):
    """Lines a session may read: no subject, no quote, no text the PR or the model wrote (D-136)."""
    lines, totals = [], collections.Counter()
    for uv in verdicts:
        counts = collections.Counter()
        for f in uv.findings:
            if isinstance(f, dict):
                category = f.get("category") if f.get("category") in categories else "other"
                severity = f.get("severity") if f.get("severity") in SEVERITIES else "other"
                counts[f"{category} {severity}"] += 1
        # a flag's pattern is the pack's own text (rules.json), never the PR's; its quoted line is the PR's
        blocking = sorted({f"{f.category} {f.pattern}" for f in uv.flags if f.tier == "blocking"})
        totals[uv.verdict] += 1
        parts = [f"{uv.unit_id[:12]} {uv.verdict}"]
        parts.append("findings " + (", ".join(f"{k} {n}" for k, n in sorted(counts.items())) or "none"))
        if blocking:
            parts.append("blocking " + ", ".join(blocking))
        if uv.unread:
            parts.append(f"{len(uv.unread)} unread")
        lines.append("; ".join(parts))
    lines.append(f"{len(verdicts)} commit(s): {totals['FLAGGED']} flagged, {totals['INCONCLUSIVE']} inconclusive, "
                 f"{totals['CLEAN']} clean")
    return lines
