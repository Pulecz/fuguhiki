"""The tag-pin check (T-006, D-017, D-056, D-188). Arch builds python-requests and its kin from an upstream git tag,
so the tag must still name the commit audited last time. The first look records (repo, tag) -> commit; a later look
at the same tag returns SAME, or MOVED when it names another commit. A move is a blocking deterministic flag: no
model verdict clears it, and the pin is never rewritten by a look, so it keeps flagging until the owner re-pins by
hand after reading the new commit.

tagpoint (`RESEARCH_landscape.md` 7.2) judges a move by the tag commit's date against the upload time; a commit date
is whatever the committer wrote, and a tag moved to an older commit passes. A recorded pin has neither gap.

The pins file is JSON, 0600 in a 0700 directory under the state dir; written whole through a temp file of its own and
`os.replace`, so a crash leaves the old file or the new one.
"""
import datetime
import json
import os
import pathlib
import re
import subprocess
import tempfile

from fuguhiki import gitrange, pr

NEW, SAME, MOVED = "new", "same", "moved"
SCHEMA = 1
SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
TIMEOUT = 300


class PinError(RuntimeError):
    """The pins file cannot be read, a commit is not an object name, or a remote cannot be asked."""


def resolve(repo, tag):
    """The commit `refs/tags/<tag>` names on `repo` now (an annotated tag peeled), from `git ls-remote` with
    `fuguhiki/pr.py` CONFIG: https and file remotes only, nothing fetched. None when the tag is not there."""
    pr.check_remote(repo)
    ref = f"refs/tags/{tag}"
    try:
        result = subprocess.run(["git", *pr.CONFIG, "ls-remote", "--", repo, ref, ref + "^{}"], check=False,
                                env=gitrange.git_env(), capture_output=True, stdin=subprocess.DEVNULL, timeout=TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise PinError(f"git ls-remote {repo} timed out after {TIMEOUT}s") from exc
    if result.returncode != 0:
        tail = result.stderr.decode(errors="backslashreplace").strip().splitlines()[-1:] or [""]
        raise PinError(f"git ls-remote {repo} exited {result.returncode}: {tail[0][:300]}")
    refs = {}
    for line in result.stdout.decode().splitlines():
        sha, _, name = line.partition("\t")
        refs[name] = sha
    return refs.get(ref + "^{}") or refs.get(ref)


class Pins:
    def __init__(self, path):
        self.path = pathlib.Path(path)
        self.pins = {}
        self.moved = []
        if self.path.exists():
            try:
                doc = json.loads(self.path.read_text())
            except (OSError, ValueError) as exc:
                raise PinError(f"{self.path}: {exc}") from exc
            if doc.get("schema") != SCHEMA or not isinstance(doc.get("pins"), dict):
                raise PinError(f"{self.path}: not a schema {SCHEMA} pins file")
            self.pins = doc["pins"]

    @staticmethod
    def key(repo, tag):
        return f"{repo} {tag}"

    def check(self, repo, tag, commit):
        """NEW (now recorded), SAME, or MOVED (the pin is kept; the move is listed in `moved`)."""
        if not SHA.fullmatch(commit or ""):
            raise PinError(f"{repo} {tag}: {commit!r} is not a commit id")
        key = self.key(repo, tag)
        pin = self.pins.get(key)
        if pin is None:
            self.pins[key] = {"commit": commit, "pinned": datetime.date.today().isoformat()}
            return NEW
        if pin["commit"] == commit:
            return SAME
        self.moved.append({"repo": repo, "tag": tag, "pinned": pin["commit"], "now": commit})
        return MOVED

    def save(self):
        """Whole-file replace through a 0600 temp file of its own (`tempfile.mkstemp`), so two runs at once never
        share one temp file; the later one's file wins, and a pin it did not know is recorded again on the next
        look."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.path.parent, 0o700)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=self.path.name + ".", suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as out:
                json.dump({"schema": SCHEMA, "pins": self.pins}, out, indent=1, sort_keys=True)
                out.write("\n")
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            pathlib.Path(tmp).unlink(missing_ok=True)
            raise
