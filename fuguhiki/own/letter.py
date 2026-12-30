"""The letter a project gets about its open findings (T-184, D-265): the list comes from the store, so that no finding is
left out by a copying hand, and `check` compares a finished letter with the store again. A letter holds ids, severity,
place and kind; what a finding says stays in the store, where `own show --full` prints it (D-065). The file's own name says
who sends it, `<sender>_handoff.md` (rule 24 of llm_slop_rules); any other name comes from fuguhiki (D-271)."""
import os
import re

from fuguhiki.own import store
from fuguhiki.terminal import shown

SHORT = store.SHORT   # hex digits of an id in a letter, more when two open ones begin alike
TO_FILL = "(TO FILL IN: "
HANDOFF = "_handoff.md"
_ID = re.compile(r"(?<![0-9a-f])[0-9a-f]{8,16}(?![0-9a-f])")

HEAD = """\
# Handoff from {sender} ({date}): (TO FILL IN: the answer in one line)

Urgency: (TO FILL IN: now, normal or low)
Kind: apply. Base: {name} (TO FILL IN: the commit that was read). Take this file's sha256, read it from disk, do what it
says, commit the result, then {done}. The sender edited nothing else here.

## The answer
(TO FILL IN: may it be released as it is, and what first)

## What to do
(TO FILL IN: the causes, each with its ids, what is wrong and the fix)

For each cause, write a test in your own suite that fails before the fix. Nothing was tried here: "read" in the list means
that the code was read and the fault stands in it, "run" that a program showed it.
(TO FILL IN: where the lesson of a repair is written down, or take this line out)

## Every open row
`python -m fuguhiki own show --profile {name} --full` in {sender}'s folder prints them with their text.

| Id | Severity | Place | Kind | Known by | Your answer so far |
|---|---|---|---|---|---|
"""

TAIL = """
## Report back
`{name}_handoff.md` in {sender}'s root: for each row the commit that fixes it, or the written reason that accepts it.
"""


class LetterError(RuntimeError):
    pass


def opened(rows):
    """The open ones of `rows`, the worst first, then by place."""
    worst = store.SEVERITIES.index
    return sorted((r for r in rows if r["status"] == "open"), key=lambda r: (-worst(r["severity"]), r["file"], r["id"]))


def short_ids(rows):
    """Each row's id cut to as few digits as tell these rows apart, never fewer than `SHORT`."""
    ids = [r["id"] for r in rows]
    size = next(n for n in range(SHORT, 65) if len({i[:n] for i in ids}) == len(set(ids)))
    return {i: i[:size] for i in ids}


def known_by(row):
    """How a finding is known: a model read the code, a program ran into it, or a scanner has a rule for it."""
    if row["check"] == "fuzz":
        return "run"
    if "review" in row["check"]:
        return "read" if row.get("verdict") else "read by the reviewer only"
    return f"scanner ({row['tool']})"


def _cell(text):
    """`text` as one cell of a table: a name from the reviewed code ends neither the cell nor the line, and the letter stays
    ASCII."""
    return shown(text).replace("\\", "\\\\").replace("|", "\\|").replace("`", "'").encode("ascii", "backslashreplace").decode()


def frame(name, rows, date, file):
    """The letter to the project `name` that will lie in `file`, its list complete, the places for the session's own words
    marked."""
    rows = opened(rows)
    if not rows:
        raise LetterError(f"{name} has no open finding, so there is no letter to write")
    ids = short_ids(rows)
    lines = [f"| {ids[r['id']]} | {r['severity']} | {_cell(r['file'])} | "
             f"{_cell((r.get('detail') or {}).get('category') or r['check'])} | {_cell(known_by(r))} | "
             f"{r.get('verdict') or 'none'} |" for r in rows]
    file = _cell(os.path.basename(file))
    sender = file.removesuffix(HANDOFF) if file.endswith(HANDOFF) else ""
    done = f"`make handoff-done FILE={file} SHA=<that sha256>`" if sender else "remove this file"
    said = dict(name=name, sender=sender or "fuguhiki")
    return HEAD.format(date=date, done=done, **said) + "\n".join(lines) + "\n" + TAIL.format(**said)


def write(path, text):
    """The letter as a new 0600 file: what lies at `path` may be one that nobody has applied yet, or a link."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        raise LetterError(f"{path} exists: read it, then move it aside") from None
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(text)


def check(text, rows):
    """A finished letter against the store, as (open ids it lacks, ids in it that are not open, how many marked places are
    still empty). Another hex number, such as a commit, is no id of this project and is left alone."""
    ids = short_ids(rows)
    fits = [[i for i in ids if i.startswith(n)] for n in set(_ID.findall(text))]
    named = {f[0] for f in fits if len(f) == 1}   # digits that fit two findings name neither
    lacks = [ids[r["id"]] for r in opened(rows) if r["id"] not in named]
    closed = [ids[r["id"]] for r in rows if r["status"] != "open" and r["id"] in named]
    return lacks, closed, text.count(TO_FILL)
