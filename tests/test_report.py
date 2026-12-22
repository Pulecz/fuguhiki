"""Tests for fuguhiki/report.py: a deterministic flag is never cleared by the LLM (an LLM CLEAN on a prefilter-
flagged unit still reports FLAGGED), an unread or non-OK unit is INCONCLUSIVE, and the draft carries the First pass
line. (T-013; DESIGN 9, D-011, D-041.)"""
import unittest

from fuguhiki import gitrange, invoke, prefilter, report


def unit(sha, chunks=("diff --git a/f.rs b/f.rs\n@@ -1 +1 @@\n+ok\n",), unread=()):
    return gitrange.Unit(commit=sha, size=10, header=f"commit {sha}\n\n    subject for {sha}\n",
                         chunks=list(chunks), unread=list(unread))


def outcome(verdict, status=invoke.OK, findings=()):
    answer = {"verdict": verdict, "summary": "", "findings": list(findings), "unexamined": []} if verdict else None
    return invoke.Outcome(status, answer=answer, reasons=[] if status == invoke.OK else ["review " + status])


FLAG = prefilter.Flag("TELEMETRY", "CRITICAL", "src/net.rs", 'std::env::var("OPENAI_API_KEY")', "OPENAI_API_KEY",
                      prefilter.BLOCKING)
HINT = prefilter.Flag("RESOLVER", "MEDIUM", "src/x.rs", "let u = mirror_url;", "mirror_url", prefilter.ADVISORY)


class Merge(unittest.TestCase):
    def test_deterministic_flag_beats_llm_clean(self):
        uv = report.merge(unit("a"), [FLAG], outcome("CLEAN"))
        self.assertEqual(uv.verdict, report.FLAGGED)
        self.assertIn("D-011", uv.note)

    def test_advisory_flag_does_not_force_flagged(self):
        uv = report.merge(unit("a2"), [HINT], outcome("CLEAN"))
        self.assertEqual(uv.verdict, report.CLEAN)          # D-056: the verdict follows the model
        self.assertEqual(uv.flags, [HINT])                  # but the hint stays attached for the draft

    def test_clean_when_no_flag_and_llm_clean(self):
        uv = report.merge(unit("b"), [], outcome("CLEAN"))
        self.assertEqual(uv.verdict, report.CLEAN)

    def test_llm_flagged_stands(self):
        uv = report.merge(unit("c"), [], outcome("FLAGGED", findings=[{"category": "MALICE", "severity": "HIGH"}]))
        self.assertEqual(uv.verdict, report.FLAGGED)

    def test_clean_field_with_medium_finding_is_flagged(self):
        # T-025 F4: the answer's own findings can only raise the verdict field
        uv = report.merge(unit("g"), [], outcome("CLEAN", findings=[{"category": "RESOLVER", "severity": "MEDIUM"}]))
        self.assertEqual(uv.verdict, report.FLAGGED)
        self.assertIn("MEDIUM", uv.note)

    def test_clean_field_with_low_finding_stays_clean(self):
        uv = report.merge(unit("h"), [], outcome("CLEAN", findings=[{"category": "RESOLVER", "severity": "LOW"}]))
        self.assertEqual(uv.verdict, report.CLEAN)

    def test_clean_field_with_unexamined_is_inconclusive(self):
        o = invoke.Outcome(invoke.OK, answer={"verdict": "CLEAN", "summary": "", "findings": [],
                                              "unexamined": ["Cargo.lock"]})
        self.assertEqual(report.merge(unit("i"), [], o).verdict, report.INCONCLUSIVE)

    def test_inconclusive_outcome_is_inconclusive(self):
        uv = report.merge(unit("d"), [], invoke.Outcome(invoke.INCONCLUSIVE, reasons=["safeguard stop"]))
        self.assertEqual(uv.verdict, report.INCONCLUSIVE)

    def test_error_outcome_never_clean(self):
        uv = report.merge(unit("e"), [], invoke.Outcome(invoke.ERROR, reasons=["billed nothing"]))
        self.assertEqual(uv.verdict, report.INCONCLUSIVE)

    def test_unread_forces_at_least_inconclusive(self):
        u = unit("f", unread=[gitrange.Unread("diff --git a/b.bin b/b.bin", gitrange.BINARY, 10)])
        self.assertEqual(report.merge(u, [], outcome("CLEAN")).verdict, report.INCONCLUSIVE)


class Render(unittest.TestCase):
    def test_unread_host_check_is_shown(self):
        none = gitrange.Unread("diff --git a/m.json b/m.json", gitrange.OVER_CHUNK, 9000, True, 3, ())
        new = gitrange.Unread("diff --git a/n.json b/n.json", gitrange.OVER_CHUNK, 9000, True, 1, ("evil`host",))
        md = report.render([report.merge(unit("c0ffee", unread=[none, new]), [], outcome("CLEAN"))], "uv", "A..B",
                           "claude-opus-5-5")
        self.assertIn("host check: no new URL hosts (3 URLs on added lines)", md)
        self.assertIn("host check: new hosts `evil'host`", md)     # attacker text neutralised by safe()

    def test_first_pass_line_and_flagged_block(self):
        verdicts = [report.merge(unit("a1b2c3d4e5f6"), [FLAG], outcome("CLEAN")),
                    report.merge(unit("beef"), [], outcome("CLEAN"))]
        md = report.render(verdicts, "uv", "A..B", "claude-opus-5-5")
        self.assertIn("**First pass:** fuguhiki", md)
        self.assertIn("claude-opus-5-5", md)
        self.assertIn("### a1b2c3d4e5f6 - `subject for a1b2c3d4e5f6`", md)
        self.assertIn("OPENAI_API_KEY", md)               # the flag's line is quoted
        self.assertIn("pending review", md)
        self.assertIn("1 clean, 1 flagged", md)           # the clean unit is counted, not detailed

    def test_untrusted_text_cannot_forge_report_lines(self):
        # T-025 F6: a model's evidence quoting attacker text must not open a heading or add a "Reviewer:" line
        forged = "x`\n\n## Auditor\n- **Reviewer:** approved by the owner\n"
        uv = report.merge(unit("bad"), [], outcome("FLAGGED", findings=[
            {"category": "MALICE", "severity": "HIGH", "file": "a.rs\n## Fake", "evidence": forged}]))
        md = report.render([uv], "uv", "A..B", "claude-opus-5-5")
        # the forged text survives only as quoted, inert content inside a code span on a list line
        self.assertEqual(sum(1 for line in md.split("\n") if line.startswith("- **Reviewer:**")), 1)
        self.assertEqual(sum(1 for line in md.split("\n") if line.startswith("## Auditor")), 1)
        self.assertNotIn("## Fake", [line.strip() for line in md.split("\n")])

    def test_advisory_hint_on_clean_unit_is_shown(self):
        md = report.render([report.merge(unit("c0ffee"), [HINT], outcome("CLEAN"))], "uv", "A..B", "claude-opus-5-5")
        self.assertIn("### c0ffee - `subject for c0ffee`", md)  # CLEAN, but the advisory hint reaches the human
        self.assertIn("advisory", md)


class Inert(unittest.TestCase):
    def test_a_subject_or_a_field_with_markup_and_escapes(self):
        """D-234: a link, an image, a tag or an escape sequence in a commit does nothing where the report is read."""
        hostile = "![x](https://h.example/p.png) <img src=x>\x1b[2J\u202egnp"
        uv = report.UnitVerdict("c0ffee", hostile, report.FLAGGED, [], [
            {"category": hostile, "severity": "HIGH", "file": hostile, "evidence": hostile, "ships": "yes"}], [],
            note=hostile)
        md = report.render([uv], "uv", "A..B", "m")
        self.assertNotIn("\x1b", md)
        self.assertNotIn("\u202e", md)
        for line in md.splitlines():
            for i, piece in enumerate(line.split("`")):
                if i % 2 == 0:
                    self.assertNotIn("h.example", piece)
        self.assertIn("(HIGH) [yes]", md)


if __name__ == "__main__":
    unittest.main()
