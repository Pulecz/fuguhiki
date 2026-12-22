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

from fuguhiki import gitrange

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


def added_lines(unit):
    """(path, text) for every added line of the unit, attributed to the file whose diff section it falls in."""
    return [(path, text) for blob in unit.chunks for kind, path, text in gitrange.patch(blob) if kind == "+"]


def changed_files(unit, kinds=("file",)):
    """Every file path the unit's sections name; with "old" among `kinds`, the names that renames came from too."""
    return [path for blob in unit.chunks for kind, path, _ in gitrange.patch(blob) if kind in kinds]


_GAP = r"[^\n]*"


class _Rule:
    """One pattern of a pack. `curl[^\\n]*\\|\\s*sh` is matched as two patterns, the second from where the first ended: on
    a line that repeats `curl` the single one starts over at each, and 100 KB of them take minutes (D-229)."""

    def __init__(self, pattern, flags):
        self.pattern = pattern
        self.parts = [re.compile(part, flags) for part in pattern.split(_GAP)]

    def search(self, line):
        """(start, end) of the match, or None."""
        start, end = None, 0
        for part in self.parts:
            m = part.search(line, end)
            if m is None:
                return None
            start, end = m.start() if start is None else start, m.end()
        return start, end


def _compile(spec):
    """(tier, rule) pairs for one category, blocking first; `case_sensitive` patterns keep their case."""
    exact = set(spec.get("case_sensitive", []))
    return [(tier, _Rule(p, 0 if p in exact else re.IGNORECASE)) for tier in (BLOCKING, ADVISORY)
            for p in spec.get(tier, [])]


def _around(line, span):
    """The part of a line to quote: its start, or for a match further on the text around that match."""
    if span[1] <= 200:
        return line.strip()[:200]
    return "..." + line[max(0, span[0] - 60):span[0] + 140].strip()


def _names_path(entry, path):
    """A `blocking_filenames` entry against a changed path, ignoring case: `dir/` matches that directory anywhere in
    the path, `*.pth` every file of that ending, anything else the file name (or a path ending in it, for an entry such
    as `.github/copilot-x.md`)."""
    entry, path = entry.lower(), path.lower()
    if entry.startswith("*"):
        return path.endswith(entry[1:])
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
    blocking pattern is recorded as blocking even if an advisory pattern also matches it, or matched another line whose
    quoted part is the same (D-229)."""
    cats = pack.rules["categories"]
    found, seen = [], {}

    def add(category, severity, path, line, pattern, tier):
        key = (category, path, line)
        flag = Flag(category, severity, path or "?", line, pattern, tier)
        if key not in seen:
            seen[key] = len(found)
            found.append(flag)
        elif tier == BLOCKING and found[seen[key]].tier != BLOCKING:
            found[seen[key]] = flag

    # Python, and what else reads these files, ends a line at a bare \r and at a few more characters than git does; a
    # shell does not, and Python takes a form feed for a space. So each rule sees git's whole line, then its pieces.
    adds = [(path, list(dict.fromkeys([text, *text.splitlines()]))) for path, text in added_lines(unit)]
    for cat, spec in cats.items():
        compiled = _compile(spec)
        paths, names = spec.get("paths"), spec.get("names")
        for path, forms in adds:
            if paths and not (path and any(p in path for p in paths)):
                continue
            if names and not _named(names, path):
                continue
            for tier, rule in compiled:
                hit = next(((text, span) for text in forms if (span := rule.search(text))), None)
                if hit:
                    add(cat, spec["severity"], path, _around(*hit), rule.pattern, tier)
                    break
    names = changed_files(unit)
    # Blocking filename rules (the pr pack, D-137): a stranger's change to CI, to what the owner's LLM sessions read or
    # load, or to what a build runs unread always needs the owner's eyes. Checked before the advisory ones, so the
    # same path is recorded as blocking. A section too large to read still names its path, and counts.
    unread_names = [p for p in (gitrange.header_path(u.what) for u in unit.unread) if p]
    stopping = changed_files(unit, ("file", "old")) + unread_names   # a CI file renamed away is a change to CI
    for cat, spec in cats.items():
        for fn in spec.get("blocking_filenames", []):
            for path in stopping:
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
                add("RESOLVER", cats["RESOLVER"]["severity"], gitrange.header_path(u.what) or u.what,
                    f"new URL host in an unread section: {host}", "unread:new-host", ADVISORY)
    # Structural rules: a changed .gitattributes or .mailmap can steer how the diff reads (S5, D-038); advisory.
    for key, spec in pack.rules.get("structural", {}).items():
        for fn in spec["filenames"]:
            for path in names:
                if path == fn or path.endswith("/" + fn):
                    add(spec["category"], spec["severity"], path, spec["note"], f"structural:{key}", ADVISORY)
    return found
