"""A second look at findings (T-183, D-267): a call of its own that gets up to `CLAIMS` findings of one commit as claims
between data markers, reads the code with the reviewer's read-only tools in the reviewer's sandbox, and answers REAL, WRONG or
UNSURE for each with the line that decides it.

The answer becomes a note on the finding. It changes no status: a finding is closed by a repair that was read, or by the
project's own answer (D-110, D-154). It is UNSURE whenever the answer cannot be relied on: the call failed or was stopped, no
answer came or two, it names a file outside the copy, or its line is not in that file. A call is never made again by itself.
"""
import collections
import dataclasses
import datetime
import json
import secrets
import time

from fuguhiki import __version__, cleanup, invoke, packs
from fuguhiki.own import review, store
from fuguhiki.terminal import shown

REAL, WRONG, UNSURE = "REAL", "WRONG", "UNSURE"
CLAIMS = 6            # findings a call: each needs its own path through the code
LOG = "check.jsonl"   # its own log: the gate's coverage, the sweep and the stamp read only log.jsonl (D-208)
CALL = "check"        # what a note on a finding calls itself, beside the reviewer's "review" (D-118)


class CheckError(RuntimeError):
    """The findings cannot be looked at as asked: an unknown id, no commit to look at, nothing to do."""


@dataclasses.dataclass(frozen=True)
class Part:
    """One call: up to `CLAIMS` findings at one commit, numbered from 1."""
    head: str
    rows: list
    prompt: str


def load_pack(prof):
    """(system prompt, answer schema); a profile's `pack` adds what is meant to be so in such code (`meant.md`, D-266)."""
    directory = packs.PACKS_DIR / "check"
    prompt = (directory / "system_prompt.md").read_text()
    return prompt + review.meant(prof), json.loads((directory / "schema.json").read_text())


def notes(row):
    """The notes this look left on a finding, oldest first."""
    return [n for n in row.get("notes") or [] if n.get("call") == CALL]


def _found_at(st, name):
    """{finding id: the commit of the newest review call that reported it}."""
    return {fid: row["head"] for log in ("log.jsonl", review.ENTRY_LOG) for row in st.reviews(name, log=log)
            for fid in row.get("finding_ids") or []}


def chosen(st, prof, ids=()):
    """The findings to look at: those named by `ids`, else every open one of the reviewer that has no such note yet."""
    rows = st.findings(prof.name)
    if not ids:
        rows = [row for row in rows if row["status"] == "open" and row["check"] == "review" and not notes(row)]
        if not rows:
            raise CheckError(f"{prof.name} has no open finding of the reviewer without a second look")
        return rows
    known = {row["id"]: row for row in rows}
    unknown = [fid for fid in ids if fid not in known]
    if unknown:
        raise CheckError(f"no finding {', '.join(unknown)} for {prof.name}")
    return [known[fid] for fid in dict.fromkeys(ids)]


def claim(n, row):
    """One finding as the call is told it: never its severity, the project's answer or an earlier note, which would lead."""
    detail = row.get("detail") or {}
    said = [f"file: {shown(row['file'])}", *(f"line: {shown(line)}" for line in row["lines"])]
    if row["check"] != "review":
        said = [f"found by: the scanner {row['tool']}", said[0], *(f"it says: {shown(line)}" for line in row["lines"])]
    said += [f"{key}: {detail[key]}" for key in ("category", "attacker", "kind", "message") if detail.get(key)]
    if detail.get("explanation"):
        said.append(f"claim: {detail['explanation']}")
    return f"Claim {n}:\n" + review.fenced("\n".join(said))


def prompt_of(prof, rows):
    kind = f"Profile: exposure {prof.exposure}{', a fork of upstream code' if prof.fork else ''}."
    return "\n".join([kind, f"{len(rows)} claim(s) to judge, each between two markers that carry a random token.",
                      *(claim(n, row) for n, row in enumerate(rows, 1))])


def _text(prof, head, path):
    """The file at that commit, or None when it holds no such file."""
    if not review.in_copy(path):
        return None
    try:
        return review._git(prof.repo, "cat-file", "blob", f"{head}:{path}").decode(errors="replace")
    except review.ReviewError:
        return None


def plan(st, prof, ids=(), pin=None):
    """([Part], [(finding, why it is UNSURE without a call)]): findings grouped by the commit they were found at, or all at
    `pin`. A line the finding quotes that is not in its file there has moved, and nothing can be said of it. Nothing is
    called."""
    heads, by_head, moved = _found_at(st, prof.name), collections.defaultdict(list), []
    rows = chosen(st, prof, ids)
    at = review._resolve(prof.repo, pin) if pin else None
    lost = [row["id"] for row in rows if not at and row["id"] not in heads]
    if lost:
        raise CheckError(f"no review call reported {', '.join(lost)}: name the commit to look at with --pin")
    for row in rows:
        head = at or heads[row["id"]]
        text = _text(prof, head, row["file"])
        if text is None:
            moved.append((row, f"{head[:12]} holds no such file"))
        elif (row.get("detail") or {}).get("quoted") and row["lines"][0] not in text:
            moved.append((row, f"the quoted line is not in the file at {head[:12]}"))
        else:
            by_head[head].append(row)
    parts = []
    for head, of_head in by_head.items():
        of_head.sort(key=lambda row: (row["file"], row["id"]))
        parts += [Part(head, some, prompt_of(prof, some))
                  for some in (of_head[i:i + CLAIMS] for i in range(0, len(of_head), CLAIMS))]
    return parts, moved


def judged(outcome, rows, tree):
    """[(answer, severity, reason, file, line)] for each of `rows`, whatever the call did."""
    if outcome.status != invoke.OK:
        why = f"the call did not end well: {'; '.join(outcome.reasons) or outcome.status}"
        return [(UNSURE, "NONE", why, "", "")] * len(rows)
    given = collections.defaultdict(list)
    for item in outcome.answer["answers"]:
        given[item["n"]].append(item)
    out = []
    for n in range(1, len(rows) + 1):
        if len(given[n]) != 1:
            out.append((UNSURE, "NONE", f"{len(given[n])} answers for this claim", "", ""))
            continue
        item = given[n][0]
        file, answer = review._relative(item["file"]), item["answer"]
        line = next((text.strip() for text in item["lines"].splitlines() if text.strip()), "")
        reason, severity = item["reason"][:2000], item["severity"] if answer == REAL else "NONE"
        if answer != UNSURE and not _holds(tree, file, line):
            answer, severity, reason = UNSURE, "NONE", f"answered {answer}, but its line is not in the file it names. {reason}"
        out.append((answer, severity, reason, file, line[:300]))
    return out


def _holds(tree, file, line):
    if not line or not review.in_copy(file) or not (tree / file).is_file():
        return False
    return line in (tree / file).read_text(errors="replace")


@store.one_run
def run(st, prof, model, ids=(), pin=None, timeout=900, claude="claude", wrap=review._sandboxed, progress=None):
    """Make the calls of `plan`: a note on each finding, a log row per call. Returns (rows, moved)."""
    if not invoke.is_full_model_id(model):
        raise CheckError(f"model must be a full id such as claude-opus-5-6, not {model!r} (D-037)")
    parts, moved = plan(st, prof, ids, pin)
    pack, progress = load_pack(prof), progress or review.Progress()
    run_id = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)
    for row, why in moved:
        _note(st, prof, row, model, run_id, "", (UNSURE, "NONE", why, "", ""))
    progress.begins(run_id, len(parts))
    rows = []
    for head, of_head in _by_head(parts):
        spikes = {row["file"] for _, part in of_head for row in part.rows if review.is_spike_code(row["file"])}
        scratch, tree, unread = review.scratch_copy(prof.repo, head, also=spikes)
        try:
            for i, part in of_head:
                raw = st.review_dir(prof.name) / f"{run_id}-{i}.events.json"
                started = time.monotonic()
                outcome = review._ask({"prompt": part.prompt}, model, pack, tree, (), raw, timeout, claude, wrap)
                answers = judged(outcome, part.rows, tree)
                for row, answer in zip(part.rows, answers):
                    _note(st, prof, row, model, run_id, head, answer)
                row = {"run": run_id, "when": review._now(), "part": i, "parts": len(parts), "head": head, "model": model,
                       "pack": CALL, "fuguhiki": __version__, "status": outcome.status, "reasons": list(outcome.reasons),
                       "answers": {r["id"]: a[0] for r, a in zip(part.rows, answers)}, "tokens": outcome.tokens,
                       "seconds": round(time.monotonic() - started), "tool_calls": len(outcome.tool_calls),
                       "reads_outside": review.outside(outcome.tool_calls), "unread_in_copy": len(unread), "raw": raw.name}
                st.log_review(prof.name, row, log=LOG)
                rows.append(row)
                progress.count(row)
                progress.made(row)
                if len(rows) < len(parts) and progress.enough():
                    return rows, moved
        finally:
            cleanup.remove_tree(scratch)
    return rows, moved


def _by_head(parts):
    """[(commit, [(number of the call, its Part)])], so that each commit is copied once."""
    out = collections.defaultdict(list)
    for i, part in enumerate(parts, 1):
        out[part.head].append((i, part))
    return out.items()


def _note(st, prof, row, model, run_id, head, answer):
    verdict, severity, reason, file, line = answer
    st.annotate(prof.name, row["id"], {"by": model, "call": CALL, "verdict": verdict, "severity": severity, "reason": reason,
                                       "file": file, "line": line, "head": head, "run": run_id, "when": review._now()})

