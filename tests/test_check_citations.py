"""tools/check_citations.py: every number in a journal's Results or a handoff's Evidence cites its source (D-149)."""
import contextlib
import importlib.util
import io
import pathlib
import shutil
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

spec = importlib.util.spec_from_file_location("check_citations", ROOT / "tools" / "check_citations.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def flagged(text, kind="journal"):
    return [n for n, _ in check.uncited(text.splitlines(), check.SECTIONS[kind])]


class Units(unittest.TestCase):
    def test_an_uncited_number_fails_and_a_cited_one_passes(self):
        text = ("# 0099 - x\n\n## Result\n"
                "- **Run:** 7 of 9 blocked.\n"
                "- **Cited:** 7 of 9 blocked (`~/.local/state/fuguhiki/x/run.log`).\n"
                "- **By commit:** 41 OK at b88b03c.\n"
                "- **By journal:** 163 of 168 (journal 0069).\n"
                "- **By RESULTS:** a fifth, 3% (RESULTS.md).\n"
                "- **By make:** 344 OK (`make test`).\n")
        self.assertEqual(flagged(text), [4])

    def test_a_hash_of_digits_only_cites_after_commit_or_in_backticks(self):
        # About 4% of 7-character hashes hold no letter (llm_vibecoding_standard's handoff of 2026-10-23).
        text = ("## Results\n"
                "- 27 of 42 at 5711144.\n"
                "- 27 of 42 (commit 5711144).\n"
                "- 27 of 42 (auditer's `5711144`).\n"
                "- 27 of 42 (`5711`).\n")
        self.assertEqual(flagged(text), [2, 5])

    def test_a_parent_or_a_lead_in_cites_for_its_children(self):
        text = ("## Results\n"
                "- **No source:**\n"
                "  - 3 of 4 found.\n"
                "- **Source** (`c10/run-3.log`):\n"
                "  - 3 of 4 found.\n"
                "    - and 2 more below it.\n"
                "\n"
                "Measured in `summary.json`:\n"
                "- 5 of 6.\n")
        self.assertEqual(flagged(text), [3])

    def test_a_wrapped_bullet_is_one_unit(self):
        text = ("## Result\n"
                "- **C-21 names:** 81 of 81, every one blocked, the run's log is\n"
                "  `~/.local/state/fuguhiki/s18-names/c21-t060.log`.\n")
        self.assertEqual(flagged(text), [])

    def test_ids_dates_versions_labels_and_code_are_not_numbers(self):
        text = ("## Result\n"
                "- D-148, C-16, S18, T1, auditer:B-2 and 2026-10-23 at 04:18; 0.5.7; run 2 and step 3; `x86_64`.\n"
                "- Journals 0066 to 0068 hold it.\n")
        self.assertEqual(flagged(text), [])

    def test_tables_and_paragraphs(self):
        text = ("## Result\n"
                "Wall times:\n"
                "\n"
                "| case | wall |\n"
                "|---|---|\n"
                "| a | 0.08 s |\n"
                "\n"
                "Wall times (`bench.log`):\n"
                "| case | wall |\n"
                "| a | 0.08 s |\n"
                "\n"
                "A paragraph that says 41 calls ran.\n"
                "\n"
                "A paragraph that says 41 calls ran, then\n"
                "wraps to b88b03c.\n")
        self.assertEqual(flagged(text), [4, 12])

    def test_a_fenced_block_and_other_sections_are_skipped(self):
        text = ("## What + why\n- 15,000 names.\n\n## Result\n```\nexit 2 after 127 lookups\n```\n"
                "## How to verify\n- 3 commands.\n")
        self.assertEqual(flagged(text), [])

    def test_a_handoff_is_read_in_its_evidence_only(self):
        text = ("# Handoff\n\n## Why\n- 5 of 6 rows.\n\n## Evidence\n- 5 of 6 passed.\n"
                "- 5 of 6 passed (`make test`).\n\n## What to do\n1. Add 2 checks.\n")
        self.assertEqual(flagged(text, "handoff"), [7])


class Files(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-citations-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        (self.tmp / "journal").mkdir()

    def run_main(self, *paths):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = check.main([str(p) for p in paths])
        return rc, out.getvalue()

    def test_old_journals_and_other_files_are_not_read(self):
        body = "## Result\n- 7 of 9.\n"
        old = self.tmp / "journal" / "0069-old.md"
        new = self.tmp / "journal" / "0070-new.md"
        other = self.tmp / "README.md"
        for path in (old, new, other):
            path.write_text(body)
        rc, out = self.run_main(old, new, other)
        self.assertEqual(rc, 1)
        self.assertIn("0070-new.md:2: uncited number", out)
        self.assertNotIn("0069-old.md", out)
        self.assertNotIn("README.md", out)

    def test_a_clean_handoff_exits_0(self):
        path = self.tmp / "x_handoff.md"
        path.write_text("## Evidence\n- 5 of 6 passed (journal 0050).\n")
        rc, out = self.run_main(path)
        self.assertEqual(rc, 0)
        self.assertIn("0 uncited", out)

    def test_an_unreadable_file_exits_2(self):
        missing = self.tmp / "journal" / "0071-gone.md"
        with contextlib.redirect_stderr(io.StringIO()):
            rc, _ = self.run_main(missing)
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
