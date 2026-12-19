#!/usr/bin/env python
"""Every number in a journal's Results or a handoff's Evidence cites where it came from (C-16, D-149).

Usage: python tools/check_citations.py [FILE ...]   (or `make citations`; no FILE: the journals from FIRST_JOURNAL on)

A unit is a bullet with its continuation lines, a paragraph or a table, inside a `## Result(s)` section of a journal
entry or the `## Evidence` section of a handoff. A unit that holds a number needs a citation in itself or in one of
its parent bullets, or in the lead-in line right above its list or table. A citation is an output file or log path, a
RESULTS.md, a commit hash, a journal entry, a benchmark id or a `make` target that reruns the check. Ids (D-149,
C-16, S18), dates, versions and anything inside backticks are not numbers; a fenced code block is the evidence itself
and is skipped. Docs only, beside `make docs-check`, which is the standard's file and is not edited here.

Exit status: 0 every number cited, 1 an uncited number (each printed as path:line), 2 a file could not be read.
"""
import pathlib
import re
import sys

FIRST_JOURNAL = 70   # journals before 0070 predate the rule (D-149); they are not rewritten
SECTIONS = {"journal": re.compile(r"^##\s+Results?\b"), "handoff": re.compile(r"^##\s+Evidence\b")}
HEADING = re.compile(r"^#{1,2}\s")
FENCE = re.compile(r"^\s*(```|~~~)")
BULLET = re.compile(r"^(\s*)(?:[-*+]|\d+[.)])\s+")
TABLE = re.compile(r"^\s*\|")
CODE_SPAN = re.compile(r"`([^`]*)`")
# A hash of digits only (about 4% of 7-character ones) looks like a count, so it cites only in backticks or after
# "commit".
CITED_SPAN = re.compile(r"/|\.(?:log|json|jsonl|md|txt|csv|out|toml|html|py|rs|sh)\b|^make\s+\S|^[0-9a-f]{7,40}$")
CITATION = re.compile(
    r"RESULTS\.md"
    r"|\bjournals?\s+\d{4}\b"
    r"|\b(?:[\w-]+:)?B-\d+\b"
    r"|\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d)[0-9a-f]{7,40}\b"
    r"|\bcommits?\s+[0-9a-f]{7,40}\b"
    r"|\b[\w.-]+\.(?:log|json|jsonl|md|txt|csv|out|toml|html|py|rs|sh)\b"
    r"|\]\([^)]+\)", re.IGNORECASE)
NOT_NUMBERS = re.compile(
    r"\b(?:[\w-]+:)?[A-Z]{1,3}-\d+\b"                  # D-149, T-060, C-21, H-3, auditer:B-2
    r"|\b[A-Z]+\d+\b"                                  # S18, M5, T1
    r"|\b\d{4}-\d{2}-\d{2}\b|\b\d{1,2}:\d{2}\b"        # dates, times
    r"|\bv?\d+(?:\.\d+){2,}\b"                         # versions
    r"|\bjournals?\s+\d{4}(?:\s*(?:,|and|to|-)\s*\d{4})*"
    r"|\b(?:run|runs|step|steps|slice|item|items|arm|phase|section|rule|checkpoint|set)\s+\d+"
    r"(?:\s*(?:,|and|to|-)\s*\d+)*", re.IGNORECASE)
DIGIT = re.compile(r"\d")


def kind_of(path):
    """'journal', 'handoff' or None (not a file the rule covers)."""
    name = path.name
    match = re.fullmatch(r"(\d{4})-.+\.md", name)
    if match and path.parent.name == "journal":
        return "journal" if int(match.group(1)) >= FIRST_JOURNAL else None
    if name.endswith("_handoff.md"):
        return "handoff"
    return None


def cites(text):
    """True when the text names a source: a path, a commit, a journal, RESULTS.md, a B-id or a `make` target."""
    if any(CITED_SPAN.search(span) for span in CODE_SPAN.findall(text)):
        return True
    return bool(CITATION.search(CODE_SPAN.sub(" ", text)))


def has_number(text):
    """True when a digit is left after code spans, ids, dates, versions and labels like "run 2" are taken out."""
    return bool(DIGIT.search(NOT_NUMBERS.sub(" ", CODE_SPAN.sub(" ", text))))


def units(lines, section):
    """The (line number, text, indent, kind) units of the checked section; kind is bullet, para or table."""
    out = []
    inside = fenced = False
    for number, line in enumerate(lines, 1):
        if FENCE.match(line):
            fenced = not fenced
            continue
        if fenced:
            continue
        if HEADING.match(line):
            inside = bool(section.match(line))
            continue
        if not inside:
            continue
        if not line.strip():
            out.append((number, "", -1, "blank"))
            continue
        bullet = BULLET.match(line)
        indent = len(line) - len(line.lstrip())
        if bullet:
            out.append((number, line.strip(), len(bullet.group(1)), "bullet"))
        elif TABLE.match(line):
            if out and out[-1][3] == "table":
                out[-1] = (out[-1][0], out[-1][1] + "\n" + line.strip(), out[-1][2], "table")
            else:
                out.append((number, line.strip(), indent, "table"))
        elif out and out[-1][3] in ("bullet", "para") and (out[-1][3] == "para" or indent > out[-1][2]):
            out[-1] = (out[-1][0], out[-1][1] + " " + line.strip(), out[-1][2], out[-1][3])
        else:
            out.append((number, line.strip(), indent, "para"))
    return out


def uncited(lines, section):
    """(line number, text) of each unit with a number and no citation in itself, its parents or its lead-in."""
    found = []
    stack = []        # (indent, cited) of the open parent bullets
    lead = False      # the paragraph right above a list or table cites
    for number, text, indent, kind in units(lines, section):
        if kind == "blank":
            continue
        if kind == "para":
            stack = []
            lead = cites(text)
            if has_number(text) and not lead:
                found.append((number, text))
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        own = cites(text)
        if has_number(text) and not (own or any(c for _, c in stack) or lead):
            found.append((number, text.split("\n")[0]))
        if kind == "bullet":   # a table is never a parent
            stack.append((indent, own))
    return found


def default_files(root):
    return sorted(p for p in (root / "docs" / "journal").glob("[0-9][0-9][0-9][0-9]-*.md") if kind_of(p))


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    root = pathlib.Path(__file__).resolve().parent.parent
    files = [pathlib.Path(a) for a in args] if args else default_files(root)
    bad = checked = 0
    for path in files:
        kind = kind_of(path)
        if kind is None:
            continue
        checked += 1
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            print(f"{path}: cannot read: {exc}", file=sys.stderr)
            return 2
        for number, text in uncited(lines, SECTIONS[kind]):
            print(f"{path}:{number}: uncited number: {text[:110]}")
            bad += 1
    print(f"citations: {checked} file(s), {bad} uncited number(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
