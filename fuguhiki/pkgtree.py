"""Two trees of a package repo and ks-aur-scanner's diff of them (T-016, D-184; the PKGBUILD step of D-017).

`write_tree` writes the tree of one revision from git objects alone: `ls-tree` names the entries, `cat-file` gives
each blob's bytes. Nothing is checked out, so the repo's own `.gitattributes` (a `PKGBUILD -diff` that makes
`git diff` print "Binary files differ", journal 0105), filters and hooks never apply. A symlink is written as a
regular file holding its target, so nothing the package commits can point the scanner outside the tree.

`scan` hands the two trees to `aur-scan` (the AUR's `aur-scanner`, `RESEARCH_landscape.md` 2.4): `aur-scan diff OLD
NEW` when the package was viewed before, `aur-scan scan NEW` when it was not, every finding then counting as added.
The scanner is required: when it is missing, `ScannerMissing` is raised and nothing is guessed. The package's files
are data to both: nothing here sources, builds or runs them.
"""
import json
import os
import pathlib
import shutil
import subprocess

from fuguhiki import gitrange

SCANNER = "aur-scan"
TIMEOUT = 120
SEVERITIES = ("critical", "high", "medium", "low", "info")   # aur-scanner-core `Severity`, serialised lowercase
CHANGE_KEYS = ("pkgbuild_changed", "scripts_changed", "scripts_added", "origins_added", "origins_removed",
               "functions_added")
_BLOB, _LINK, _COMMIT = "100", "120000", "160000"
BLOB_MAX, TREE_MAX, ENTRIES_MAX = 8 << 20, 64 << 20, 5000   # a package repo is a few text files (D-234)
SYMLINK = "a symlink, written as its target's name"


class PkgTreeError(RuntimeError):
    """A tree cannot be written, or the scanner failed or answered in a shape this module does not know."""


class ScannerMissing(PkgTreeError):
    """`aur-scan` is not on PATH (D-184: required, never skipped)."""


def _git_bytes(repo, *args):
    try:
        result = subprocess.run(["git", "-C", str(repo), *args], env=gitrange.git_env(), capture_output=True,
                                stdin=subprocess.DEVNULL, timeout=TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise PkgTreeError(f"git {args[0]} timed out after {TIMEOUT}s") from exc
    if result.returncode != 0:
        tail = result.stderr.decode(errors="backslashreplace").strip().splitlines()[-1:] or [""]
        raise PkgTreeError(f"git {args[0]} exited {result.returncode}: {tail[0][:300]}")
    return result.stdout


def safe_path(name):
    """A tree entry's path as relative parts, or None when it could leave the tree or reach git's own directory."""
    parts = name.split("/")
    if not name or name.startswith("/") or any(p in ("", ".", "..") or p.lower() == ".git" for p in parts):
        return None
    return parts


def write_tree(repo, rev, dest):
    """Write `rev`'s tree under `dest` (created, must not exist); `rev` None writes nothing (a package never viewed).
    Returns (written, skipped): the paths written, and the entries whose content is not there with the reason: not
    written, over BLOB_MAX, TREE_MAX or ENTRIES_MAX, or a symlink, which is in both lists (SYMLINK): makepkg follows a
    link that the scanner sees as one line of text (D-234)."""
    dest = pathlib.Path(dest)
    dest.mkdir(parents=True, mode=0o700)
    if rev is None:
        return [], []
    listing = _git_bytes(repo, "ls-tree", "-r", "-l", "-z", "--full-tree", "--end-of-options", rev)
    written, skipped, total = [], [], 0
    for entry in listing.split(b"\0"):
        if not entry:
            continue
        meta, _, raw_name = entry.partition(b"\t")
        mode, _kind, sha, size = meta.decode().split()
        name = raw_name.decode(errors="backslashreplace")
        parts = safe_path(name)
        if parts is None:
            skipped.append((name, "path leaves the tree"))
            continue
        if mode == _COMMIT:
            skipped.append((name, "submodule"))
            continue
        if not (mode.startswith(_BLOB) or mode == _LINK):
            skipped.append((name, f"mode {mode}"))
            continue
        if int(size) > BLOB_MAX or total + int(size) > TREE_MAX or len(written) >= ENTRIES_MAX:
            skipped.append((name, "over the size limit"))
            continue
        total += int(size)
        if mode == _LINK:
            skipped.append((name, SYMLINK))
        target = dest.joinpath(*parts)
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        data = _git_bytes(repo, "cat-file", "blob", sha)
        # never a symlink, never executable: the scanner reads text, nothing here runs it
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(data)
        written.append(name)
    return written, skipped


def _finding(item):
    if not isinstance(item, dict) or not isinstance(item.get("id"), str):
        raise PkgTreeError(f"{SCANNER} finding without an id: {str(item)[:200]}")
    severity = item.get("severity")
    if severity not in SEVERITIES:
        raise PkgTreeError(f"{SCANNER} severity {severity!r} is not one of {', '.join(SEVERITIES)}")
    return {"id": item["id"], "severity": severity, "category": str(item.get("category", "")),
            "title": str(item.get("title", ""))}


def _run(argv, cwd):
    if shutil.which(argv[0]) is None:
        raise ScannerMissing(f"{argv[0]} not found on PATH: install the AUR package aur-scanner (D-184)")
    try:
        result = subprocess.run(argv, cwd=cwd, capture_output=True, stdin=subprocess.DEVNULL, timeout=TIMEOUT,
                                env={**gitrange.git_env(), "NO_COLOR": "1"})
    except subprocess.TimeoutExpired as exc:
        raise PkgTreeError(f"{argv[0]} {argv[2]} timed out after {TIMEOUT}s") from exc
    if result.returncode != 0:
        tail = result.stderr.decode(errors="backslashreplace").strip().splitlines()[-1:] or [""]
        raise PkgTreeError(f"{argv[0]} {argv[2]} exited {result.returncode}: {tail[0][:300]}")
    try:
        doc = json.loads(result.stdout)
    except (ValueError, RecursionError) as exc:
        raise PkgTreeError(f"{argv[0]} {argv[2]} printed no JSON: {exc}") from None
    if not isinstance(doc, dict):
        raise PkgTreeError(f"{argv[0]} {argv[2]} printed {type(doc).__name__}, not an object")
    return doc


def scan(old, new, scanner=SCANNER):
    """The scanner's view of `old` to `new` (directories from `write_tree`; `old` None for a package never viewed):
    {"first_view", "added", "removed", "unchanged", "changes"}, each finding {id, severity, category, title}."""
    new = pathlib.Path(new)
    cwd = new.parent
    if old is None:
        doc = _run([scanner, "--no-color", "scan", str(new), "--format", "json"], cwd)
        findings = doc.get("findings")
        if not isinstance(findings, list):
            raise PkgTreeError(f"{scanner} scan: no findings list")
        return {"first_view": True, "added": [_finding(f) for f in findings], "removed": [], "unchanged": 0,
                "changes": {}}
    doc = _run([scanner, "--no-color", "diff", str(old), str(new), "--format", "json"], cwd)
    added, removed, changes = doc.get("added"), doc.get("removed"), doc.get("changes")
    if not isinstance(added, list) or not isinstance(removed, list) or not isinstance(changes, dict):
        raise PkgTreeError(f"{scanner} diff: no added, removed or changes")
    return {"first_view": False, "added": [_finding(f) for f in added], "removed": [_finding(f) for f in removed],
            "unchanged": int(doc.get("unchanged_count") or 0),
            "changes": {k: changes[k] for k in CHANGE_KEYS if k in changes}}
