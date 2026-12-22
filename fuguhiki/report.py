"""Merge the deterministic prefilter flags with the LLM review and render the draft report (DESIGN 9, D-011, D-041,
D-054). The one rule that matters: a deterministic flag can only raise a unit's verdict, never lower it -- the LLM
may add findings or annotate, never clear a flag (principle 3). The draft lands in fuguhiki's own output directory
in the shape of a private repo's daily-report template, "Reviewer: pending review"; a human adjudicates (D-011, D-026).
"""
import dataclasses
import json
import pathlib
import re

from fuguhiki import __version__, invoke
from fuguhiki.terminal import shown

FLAGGED, INCONCLUSIVE, CLEAN = "FLAGGED", "INCONCLUSIVE", "CLEAN"
_RANK = {CLEAN: 0, INCONCLUSIVE: 1, FLAGGED: 2}


@dataclasses.dataclass
class UnitVerdict:
    unit_id: str
    subject: str
    verdict: str
    flags: list          # prefilter Flags (deterministic)
    findings: list       # LLM findings (dicts from structured_output)
    unread: list         # gitrange Unread entries
    llm_verdict: str = None
    note: str = ""       # why, when the LLM verdict was overridden or the call did not succeed


def subject_of(unit):
    """The commit subject from a `--format=fuller` header: the first indented message line."""
    saw_blank = False
    for line in unit.header.split("\n"):
        if line == "":
            saw_blank = True
        elif saw_blank and line.startswith("    "):
            return line.strip()
    return "(no subject)"


def merge(unit, flags, outcome):
    """One unit's verdict. A prefilter flag forces FLAGGED (D-011); anything unread or a non-OK call is at least
    INCONCLUSIVE (principle 4, 5); otherwise the LLM's own verdict stands."""
    answer = outcome.answer or {}
    llm_verdict = answer.get("verdict")
    findings = answer.get("findings", []) if isinstance(answer.get("findings"), list) else []
    note = ""

    if outcome.status == invoke.OK and llm_verdict in (CLEAN, INCONCLUSIVE, FLAGGED):
        verdict = llm_verdict
        # The answer's own content can only raise its verdict field (T-025 F4, principle 5): a MEDIUM+ finding means
        # FLAGGED and anything listed as unexamined means at least INCONCLUSIVE, whatever the field says.
        if any(f.get("severity") in ("MEDIUM", "HIGH", "CRITICAL") for f in findings if isinstance(f, dict)):
            if _RANK[verdict] < _RANK[FLAGGED]:
                note = f"verdict field said {verdict} but a finding is MEDIUM or above"
                verdict = FLAGGED
        if answer.get("unexamined") and _RANK[verdict] < _RANK[INCONCLUSIVE]:
            note = f"verdict field said {verdict} but the answer lists unexamined parts"
            verdict = INCONCLUSIVE
    else:
        verdict = INCONCLUSIVE
        note = "; ".join(outcome.reasons) or f"review {outcome.status}"

    if unit.unread and _RANK[verdict] < _RANK[INCONCLUSIVE]:
        verdict = INCONCLUSIVE
        note = (note + "; " if note else "") + "unread sections"

    # Only a BLOCKING deterministic flag forces FLAGGED and survives any model verdict (D-011, D-056). Advisory flags
    # are hints: shown in the draft, named to the model, but the verdict follows the model and the human.
    blocking = [f for f in flags if getattr(f, "tier", "advisory") == "blocking"]
    if blocking and _RANK[verdict] < _RANK[FLAGGED]:
        verdict = FLAGGED
        if llm_verdict and llm_verdict != FLAGGED:
            note = (note + "; " if note else "") + f"blocking flag kept over LLM {llm_verdict} (D-011, D-056)"

    return UnitVerdict(unit.commit, subject_of(unit), verdict, flags, findings, unit.unread,
                       llm_verdict=llm_verdict, note=note)


def safe(text, limit=200):
    """Untrusted text (a commit subject, an added line, a path, a model's evidence) made inert for the markdown draft
    (T-025 F6): one line, backticks neutralised, truncated. It can no longer open a heading, end a code span, or
    forge a line such as a "Reviewer:" verdict that the human adjudicator would read as the tool's own."""
    flat = shown(" ".join(str(text).split())).replace("`", "'")   # an escape sequence is spelled out (D-234)
    return flat if len(flat) <= limit else flat[:limit] + "..."


def span(text, limit=200):
    """`safe` text in a code span: a link, an image or a tag in it stays text in a markdown viewer (D-234)."""
    return f"`{safe(text, limit) or ' '}`"


def _word(text):
    """A field that holds one word of the schema; anything else the model put there is quoted as text."""
    return str(text) if re.fullmatch(r"[A-Za-z0-9_-]{1,40}", str(text)) else span(text, 40)


def _quote_flags(uv):
    out = []
    for f in uv.flags:
        out.append(f"  - {f.category} ({f.severity}) [deterministic, {getattr(f, 'tier', 'advisory')}] "
                   f"`{safe(f.path)}`: `{safe(f.line)}`")
    for fd in uv.findings:
        out.append(f"  - {_word(fd.get('category'))} ({_word(fd.get('severity'))}) "
                   f"[{_word(fd.get('ships', 'unknown'))}] `{safe(fd.get('file', '?'))}`: "
                   f"`{safe(fd.get('evidence', ''))}`")
    for u in uv.unread:
        line = f"  - unread: `{safe(u.what)}` ({u.reason})"
        if getattr(u, "checked", False):   # T-043, D-090: the deterministic host scan of the unread section
            hosts = ", ".join(span(h, 80) for h in u.new_hosts)
            line += (f"; host check: new hosts {hosts}" if hosts else
                     f"; host check: no new URL hosts ({u.urls} URLs on added lines)")
        out.append(line)
    return out


def render(verdicts, repo, spec, model):
    """The draft report markdown in a private repo's daily-report shape (D-041). `verdicts` are UnitVerdict, in
    order."""
    counts = {FLAGGED: 0, INCONCLUSIVE: 0, CLEAN: 0}
    for uv in verdicts:
        counts[uv.verdict] += 1
    lines = [
        f"# Audit Report (draft) - {repo}",
        "",
        "## Summary",
        f"- **Upstream repo:** {repo}",
        f"- **Commits reviewed:** {len(verdicts)}",
        f"- **Date range:** {spec}",
        f"- **Result:** {counts[CLEAN]} clean, {counts[FLAGGED]} flagged, {counts[INCONCLUSIVE]} inconclusive",
        f"- **First pass:** fuguhiki {__version__} ({model})",
        "",
        "## Commits",
        "",
    ]
    for uv in verdicts:
        # A CLEAN unit is detailed only when something deterministic or the model said something about it: advisory
        # hints and findings must reach the human even when the verdict stays CLEAN (D-056).
        if uv.verdict == CLEAN and not uv.flags and not uv.findings:
            continue
        lines.append(f"### {uv.unit_id[:12]} - {span(uv.subject, 120)}")
        lines.append(f"- **Decision:** {uv.verdict}")
        if uv.note:
            lines.append(f"- **Note:** {span(uv.note, 300)}")
        lines.append("- **Evidence:**")
        lines.extend(_quote_flags(uv) or ["  - (none quoted)"])
        lines.append("")
    lines += [
        "## Auditor",
        "- **Engine:** fuguhiki first pass; " + model,
        "- **Reviewer:** pending review",
        "",
    ]
    return "\n".join(lines)


def write(verdicts, repo, spec, model, out_dir):
    """Write `<out>/report-<repo>.md` and `<out>/verdicts-<repo>.jsonl`; return the markdown."""
    out_dir = pathlib.Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    markdown = render(verdicts, repo, spec, model)
    (out_dir / f"report-{repo}.md").write_text(markdown)
    with (out_dir / f"verdicts-{repo}.jsonl").open("w") as handle:
        for uv in verdicts:
            handle.write(json.dumps({
                "unit": uv.unit_id, "subject": uv.subject, "verdict": uv.verdict, "llm_verdict": uv.llm_verdict,
                "flags": [dataclasses.asdict(f) for f in uv.flags], "findings": uv.findings,
                "unread": [u.what for u in uv.unread], "note": uv.note,
            }) + "\n")
    return markdown
