"""The owner's AUR updates as `aur view` hands them to a pager (T-018, D-184, D-185; DESIGN 8 upstream-2).

`aur view` (aurutils `lib/util/aur-view`) puts one absolute symlink per queued package into a temp directory, and
records the head it showed in `$AUR_VIEW_DB/<pkg>` only after the pager exits 0. So while the pager runs, that
record is the revision the owner last looked at. Per package this module writes the tree at that revision (none when
the package was never viewed) and at HEAD with `pkgtree.write_tree`, from git objects alone. It then hands both to
`aur-scan` (`pkgtree.scan`).

What it prints is counts and the scanner's rule ids (`summary`), and `report` is the versioned JSON for an AUR
helper's review pane (D-185). Nothing here builds, sources or runs a package file, and no model
is called (0 tokens).
"""
import collections
import os
import pathlib
import re
import tempfile

from fuguhiki import __version__, cleanup, gitrange, pkgtree

SCHEMA = 1
REV = re.compile(r"[0-9a-f]{40}([0-9a-f]{24})?")   # sha1 or sha256 object names
LEVELS = ("critical", "high", "medium", "low", "info")


class AurViewError(RuntimeError):
    """The directory is not one `aur view` made, or a package in it is not a git repository."""


def view_db(env=None):
    """`$AUR_VIEW_DB`, defaulted as aur-view does (line 13): `$XDG_DATA_HOME/aurutils/view`."""
    env = os.environ if env is None else env
    if env.get("AUR_VIEW_DB"):
        return pathlib.Path(env["AUR_VIEW_DB"])
    if env.get("XDG_DATA_HOME"):
        return pathlib.Path(env["XDG_DATA_HOME"]) / "aurutils" / "view"
    if env.get("HOME"):
        return pathlib.Path(env["HOME"]) / ".local" / "share" / "aurutils" / "view"
    raise AurViewError("neither AUR_VIEW_DB, XDG_DATA_HOME nor HOME is set")


def packages(directory):
    """(name, repo) per symlink to a directory in `directory`, sorted; the `<pkg>.diff` files and anything else are
    not packages."""
    directory = pathlib.Path(directory)
    if not directory.is_dir():
        raise AurViewError(f"{directory} is not a directory")
    found = []
    for entry in sorted(directory.iterdir()):
        if entry.is_symlink() and entry.is_dir():
            found.append((entry.name, pathlib.Path(os.path.realpath(entry))))
    return found


def last_viewed(repo, record):
    """(revision or None, state): the record's revision when it names a commit of the repo; state `ok`, `none` (never
    viewed) or `invalid` (aur-view itself then falls back to the empty tree, line 146)."""
    if not record.is_file():
        return None, "none"
    lines = record.read_text(errors="replace").splitlines()
    rev = lines[0].strip() if lines else ""
    if not REV.fullmatch(rev):
        return None, "invalid"
    try:
        gitrange.resolve(repo, rev)
    except gitrange.GitError:
        return None, "invalid"
    return rev, "ok"


def unseen(skipped):
    """A finding for each entry whose content the scanner was not given (D-234). `install=` takes any name and a PKGBUILD
    can source any file, so no name makes an entry harmless; the two that makepkg reads by name are critical."""
    return [{"id": "FUGUHIKI-UNSEEN", "category": "fuguhiki",
             "severity": "critical" if path == "PKGBUILD" or path.endswith(".install") else "high",
             "title": f"{path}: {why}; the scanner did not see it, and makepkg may run it"}
            for path, why in skipped]


def check_package(name, repo, db, scanner=pkgtree.SCANNER):
    """One package's record: its range, the scanner's added findings and structural changes, the attributes note."""
    try:
        head = gitrange.resolve(repo, "HEAD")
    except gitrange.GitError as exc:
        raise AurViewError(f"{name}: not a git repository at {repo}: {exc}") from None
    base, state = last_viewed(repo, db / name)
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-aur-view-"))
    try:
        old = scratch / "old"
        _, old_skipped = pkgtree.write_tree(repo, base, old)
        new = scratch / "new"
        written, skipped = pkgtree.write_tree(repo, head, new)
        result = pkgtree.scan(old if base else None, new, scanner=scanner)
    finally:
        cleanup.remove_tree(scratch)
    return {"package": name, "head": head, "viewed": base, "view_record": state,
            "attributes": ".gitattributes" in written,
            "skipped": sorted({path for path, _ in skipped + old_skipped}),
            "first_view": result["first_view"], "added": unseen(skipped) + result["added"],
            "removed": len(result["removed"]), "unchanged": result["unchanged"], "changes": result["changes"]}


def check(directory, db=None, scanner=pkgtree.SCANNER):
    """Every package in an `aur view` directory, in name order."""
    db = view_db() if db is None else pathlib.Path(db)
    found = packages(directory)
    if not found:
        raise AurViewError(f"no package symlink in {directory}: not a directory `aur view` made")
    return [check_package(name, repo, db, scanner) for name, repo in found]


def report(records, directory):
    """D-185's contract for an AUR helper's review pane: `schema` 1. Finding titles are the scanner's and may quote
    the package's text: for the owner's own screen, not for a model session."""
    return {"schema": SCHEMA, "fuguhiki": __version__, "dir": str(directory), "packages": records}


def structural(changes):
    """aur-scan's structural changes as labels with counts; `pkgbuild_changed` is left out, every update has it."""
    out = []
    if changes.get("scripts_added"):
        out.append("install script gained")
    elif changes.get("scripts_changed"):
        out.append("install script changed")
    for key, label in (("origins_added", "new source origin"), ("origins_removed", "source origin gone"),
                       ("functions_added", "new function")):
        if changes.get(key):
            out.append(f"{label} {len(changes[key])}")
    return out


def summary(records):
    """Lines a session may read: per package its range, counts by severity, rule ids, structural changes by count, the
    attributes and skipped notes. Never a title, a URL or a line of the package."""
    lines, totals = [], collections.Counter()
    for r in records:
        span = f"{r['viewed'][:12]}..{r['head'][:12]}" if r["viewed"] else f"first view at {r['head'][:12]}"
        if r["view_record"] == "invalid":
            span += " (view record invalid)"
        counts = collections.Counter(f["severity"] for f in r["added"])
        parts = [f"{r['package']} {span}",
                 "added " + (", ".join(f"{lv} {counts[lv]}" for lv in LEVELS if counts[lv]) or "none")]
        ids = sorted({f["id"] for f in r["added"] if f["severity"] in ("critical", "high")})
        if ids:
            parts.append("high+ " + ", ".join(ids))
        parts.extend(structural(r["changes"]))
        if r["attributes"]:
            parts.append(".gitattributes present: aur view's own diff may hide text (journal 0105)")
        if r["skipped"]:
            parts.append(f"links or entries not written {len(r['skipped'])}")
        lines.append("; ".join(parts))
        totals["high+"] += 1 if ids else 0
    lines.append(f"{len(records)} package(s): {totals['high+']} with an added finding of high or above")
    return lines
