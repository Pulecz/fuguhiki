"""The deterministic prefilter (DESIGN 9, D-011, D-034, S5). It runs a rule pack's patterns over a unit's added
lines and changed files and returns the flags it finds, each quoting the matched line with its file. A flag raised
here is never cleared by the LLM (D-011): the merge step (T-013) keeps it.

The matching is pure Python `re` over strings, never a shell pipe, so the SIGPIPE flag-drop that D-034 recorded in
a private repo's scanner cannot happen here. Unlike that scanner, this prefilter checks every category (GATING and
REGISTRY included) and does not skip test or fixture files.
"""
import dataclasses
import fnmatch
import posixpath
import re

BLOCKING, ADVISORY = "blocking", "advisory"


@dataclasses.dataclass(frozen=True)
class Flag:
    """One deterministic hit: the category, its default severity, the file, the line (or note) it rests on, and its
    tier (D-056): a blocking flag forces FLAGGED and is never cleared; an advisory flag is a hint."""

    category: str
    severity: str
    path: str
    line: str
    pattern: str
    tier: str = ADVISORY


def _b_path(diff_git_line):
    """The `b/<path>` side of a `diff --git a/x b/y` header, or None."""
    parts = diff_git_line.split(" b/", 1)
    return parts[1].strip() if len(parts) == 2 else None


def added_lines(unit):
    """(path, text) for every added line of the unit (lines starting with `+`, not the `+++` header), attributed to
    the file whose diff section they fall in."""
    out, path = [], None
    for blob in [unit.header, *unit.chunks]:
        for line in blob.split("\n"):
            if line.startswith("diff --git "):
                path = _b_path(line)
            elif line.startswith("+++ b/"):
                path = line[6:].strip()
            elif line.startswith("+") and not line.startswith("+++"):
                out.append((path, line[1:]))
    return out


def changed_files(unit):
    """Every file path named by a `diff --git` header in the unit."""
    files = []
    for blob in [unit.header, *unit.chunks]:
        for line in blob.split("\n"):
            if line.startswith("diff --git "):
                path = _b_path(line)
                if path:
                    files.append(path)
    return files


def _compile(spec):
    """(tier, compiled pattern) pairs for one category, blocking first; `case_sensitive` patterns keep their case."""
    exact = set(spec.get("case_sensitive", []))
    out = []
    for tier in (BLOCKING, ADVISORY):
        for p in spec.get(tier, []):
            out.append((tier, re.compile(p, 0 if p in exact else re.IGNORECASE)))
    return out


def _names_path(entry, path):
    """A `blocking_filenames` entry against a changed path, ignoring case: `dir/` matches that directory anywhere in
    the path, anything else the file name (or a path ending in it, for an entry such as `.github/copilot-x.md`)."""
    entry, path = entry.lower(), path.lower()
    if entry.endswith("/"):
        return ("/" + path).find("/" + entry) >= 0
    return path == entry or path.endswith("/" + entry)


def _named(globs, path):
    """True when the file name of `path` matches one of `globs` (fnmatch, ignoring case): `setup.py` is the file
    `setup.py` in any directory, never `test_setup.py`, which a `paths` substring would match (D-187)."""
    name = posixpath.basename(path or "").lower()
    return any(fnmatch.fnmatchcase(name, g.lower()) for g in globs)


def flags(pack, unit):
    """Every deterministic flag the pack raises on the unit, de-duplicated, order stable. A line that matches a
    blocking pattern is recorded as blocking even if an advisory pattern also matches it."""
    cats = pack.rules["categories"]
    found, seen = [], set()

    def add(category, severity, path, line, pattern, tier):
        key = (category, path, line)
        if key not in seen:
            seen.add(key)
            found.append(Flag(category, severity, path or "?", line, pattern, tier))

    adds = added_lines(unit)
    for cat, spec in cats.items():
        compiled = _compile(spec)
        paths, names = spec.get("paths"), spec.get("names")
        for path, text in adds:
            if paths and not (path and any(p in path for p in paths)):
                continue
            if names and not _named(names, path):
                continue
            for tier, rx in compiled:
                if rx.search(text):
                    add(cat, spec["severity"], path, text.strip()[:200], rx.pattern, tier)
                    break
    names = changed_files(unit)
    # Blocking filename rules (the pr pack, D-137): a stranger's change to CI, to what the owner's LLM sessions read or
    # load, or to what a build runs unread always needs the owner's eyes. Checked before the advisory ones, so the
    # same path is recorded as blocking. A section too large to read still names its path, and counts.
    unread_names = [p for p in (_b_path(u.what) for u in unit.unread) if p]
    for cat, spec in cats.items():
        for fn in spec.get("blocking_filenames", []):
            for path in names + unread_names:
                if _names_path(fn, path):
                    add(cat, spec["severity"], path, f"changed file: {path}", f"filename:{fn}", BLOCKING)
    # Filename rules are advisory: a watched name in a changed path is a hint, not a verdict (D-056; on the labelled
    # set the CODEX/OPENNESS filename rules hit only hard negatives).
    for cat, spec in cats.items():
        for fn in spec.get("filenames", []):
            for path in names:
                if fn.lower() in path.lower():  # the scanner matches file names case-insensitively
                    add(cat, spec["severity"], path, f"changed file: {path}", f"filename:{fn}", ADVISORY)
    # Unread sections: a URL host that only the unread part adds is a RESOLVER hint (T-043, D-090); the unit stays
    # INCONCLUSIVE either way (principle 4), the flag says where to look.
    if "RESOLVER" in cats:
        for u in unit.unread:
            for host in getattr(u, "new_hosts", ()):
                add("RESOLVER", cats["RESOLVER"]["severity"], _b_path(u.what) or u.what,
                    f"new URL host in an unread section: {host}", "unread:new-host", ADVISORY)
    # Structural rules: a changed .gitattributes or .mailmap can steer how the diff reads (S5, D-038); advisory.
    for key, spec in pack.rules.get("structural", {}).items():
        for fn in spec["filenames"]:
            for path in names:
                if path == fn or path.endswith("/" + fn):
                    add(spec["category"], spec["severity"], path, spec["note"], f"structural:{key}", ADVISORY)
    return found
