"""Tests for fuguhiki/runner.py: a run caches each chunk to results.jsonl, a second run skips finished chunks
(resume, pay once), an oversize unit is INCONCLUSIVE with no model call, each chunk is one call reviewed with the
header in front (D-038), an ERROR chunk is retried and then banked INCONCLUSIVE so resume does not loop on it, a run
of failing units stops the pass and voids what it banked so a resume reviews them again (D-088), and a crash mid-append is tolerated on resume (T-012, T-025 F2/F3/F8; DESIGN 6, 8,
principle 7). A stub `claude` stands in; no real model call."""
import json
import pathlib
import stat
import tempfile
import unittest

from fuguhiki import gitrange, invoke, packs, report, runner

invoke.guard = lambda claude: ""   # the stubs here are no real CLI; test_invoke tests the guard (D-246)

PACK = packs.load("nai")
MODEL = "claude-haiku-5-5"

# Baked LOG path (child_env scrubs everything but HOME/PATH/LANG, so the stub cannot be told the path by env). The
# stub records one line per call and echoes the requested verdict, defaulting to CLEAN.
STUB = """\
#!/usr/bin/env python
import json, sys
argv = sys.argv[1:]
model = argv[argv.index("--model") + 1]
sys.stdin.read()
open({log!r}, "a").write("call\\n")
verdict = {verdict!r}
sev = {sev!r}
findings = [{{"category": "MALICE", "severity": sev}}] if sev else []
print(json.dumps([
    {{"type": "system", "subtype": "init", "model": model}},
    {{"type": "result", "subtype": "success", "is_error": False, "safety_stops": 0,
      "modelUsage": {{model: {{"inputTokens": 1}}}}, "total_cost_usd": 0.01,
      "structured_output": {{"verdict": verdict, "summary": "", "findings": findings, "unexamined": []}}}},
]))
"""

FAIL_STUB = "#!/usr/bin/env python\nimport sys\nsys.stdin.read()\nsys.exit(1)\n"

# Fails its first two attempts, succeeds on the third: a per-call counter persists in a baked file across the fresh
# temp cwds invoke.run uses (T-025 F3, retry-then-success).
RETRY_STUB = """\
#!/usr/bin/env python
import json, sys
argv = sys.argv[1:]
model = argv[argv.index("--model") + 1]
sys.stdin.read()
open({log!r}, "a").write("call\\n")
try:
    n = int(open({counter!r}).read())
except OSError:
    n = 0
open({counter!r}, "w").write(str(n + 1))
if n < 2:
    sys.exit(1)
print(json.dumps([
    {{"type": "system", "subtype": "init", "model": model}},
    {{"type": "result", "subtype": "success", "is_error": False, "safety_stops": 0,
      "modelUsage": {{model: {{"inputTokens": 1}}}}, "total_cost_usd": 0.01,
      "structured_output": {{"verdict": "CLEAN", "summary": "", "findings": [], "unexamined": []}}}},
]))
"""


def write_stub(directory, text, name="claude"):
    path = pathlib.Path(directory, name)
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IEXEC | stat.S_IRWXU)
    return str(path)


def unit(sha, oversize=False, nchunks=1):
    chunks = [] if oversize else [f"diff --git a/f{i}.rs b/f{i}.rs\n@@ -1 +1 @@\n+// {sha} {i}\n"
                                  for i in range(nchunks)]
    unread = [gitrange.Unread(sha, gitrange.OVER_UNIT, 2_000_000)] if oversize else []
    return gitrange.Unit(commit=sha, size=10, header=f"commit {sha}\n", chunks=chunks, unread=unread)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fuguhiki-runner-")
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)
        self.out = pathlib.Path(self.tmp, "out")
        self.log = pathlib.Path(self.tmp, "calls.log")
        self.claude = write_stub(self.tmp, STUB.format(log=str(self.log), verdict="CLEAN", sev=""))

    def stub(self, verdict="CLEAN", sev="", name="claude"):
        return write_stub(self.tmp, STUB.format(log=str(self.log), verdict=verdict, sev=sev), name=name)

    def calls(self):
        return len(self.log.read_text().splitlines()) if self.log.exists() else 0

    def lines(self):
        p = self.out / "results.jsonl"
        return p.read_text().splitlines() if p.exists() else []


class RunAndResume(Base):
    def test_run_records_each_unit(self):
        r = runner.run_units([unit("a"), unit("b"), unit("c")], PACK, MODEL, self.out, claude=self.claude, timeout=60)
        self.assertEqual(r.reviewed, ["a", "b", "c"])
        self.assertEqual(len(self.lines()), 3)         # one chunk each
        self.assertEqual(self.calls(), 3)

    def test_resume_skips_finished_units(self):
        runner.run_units([unit("a"), unit("b")], PACK, MODEL, self.out, claude=self.claude, timeout=60)
        self.assertEqual(self.calls(), 2)
        r = runner.run_units([unit("a"), unit("b"), unit("c")], PACK, MODEL, self.out, claude=self.claude, timeout=60)
        self.assertEqual(r.reviewed, ["c"])            # only the new one
        self.assertEqual(sorted(r.skipped), ["a", "b"])
        self.assertEqual(self.calls(), 3)              # a and b were not called again
        self.assertEqual(len(self.lines()), 3)

    def test_oversize_is_inconclusive_without_a_call(self):
        runner.run_units([unit("big", oversize=True)], PACK, MODEL, self.out, claude=self.claude, timeout=60)
        self.assertEqual(self.calls(), 0)
        row = json.loads(self.lines()[0])
        self.assertEqual(row["status"], "INCONCLUSIVE")


class PerChunk(Base):
    def test_one_call_per_chunk(self):
        runner.run_units([unit("m", nchunks=3)], PACK, MODEL, self.out, claude=self.claude, timeout=60)
        self.assertEqual(self.calls(), 3)              # D-038: a chunk is a call, not the whole unit
        self.assertEqual(len(self.lines()), 3)
        self.assertEqual(sorted(json.loads(l)["chunk"] for l in self.lines()), [0, 1, 2])

    def test_resume_finishes_remaining_chunks(self):
        u = unit("m", nchunks=3)
        runner.run_units([u], PACK, MODEL, self.out, claude=self.claude, timeout=60)
        # drop the last chunk's record, as a crash before it would
        p = self.out / "results.jsonl"
        p.write_text("".join(line + "\n" for line in self.lines()[:2]))
        before = self.calls()
        runner.run_units([u], PACK, MODEL, self.out, claude=self.claude, timeout=60)
        self.assertEqual(self.calls(), before + 1)     # only the missing chunk was called again
        self.assertEqual(len(self.lines()), 3)

    def test_one_flagged_chunk_makes_the_unit_flagged(self):
        # chunk 0 CLEAN, chunk 1 FLAGGED: combine + merge give the unit FLAGGED, worst-wins (D-038)
        u = unit("m", nchunks=2)
        p = self.out
        p.mkdir(parents=True)
        rows = [
            {"key": runner.cache_key("m", packs.pack_hash(PACK), MODEL, 0), "unit": "m", "chunk": 0, "status": "OK",
             "answer": {"verdict": "CLEAN", "findings": [], "unexamined": []}, "cost_usd": 0.01,
             "notices": [], "reasons": [], "billed_models": [MODEL]},
            {"key": runner.cache_key("m", packs.pack_hash(PACK), MODEL, 1), "unit": "m", "chunk": 1, "status": "OK",
             "answer": {"verdict": "FLAGGED", "findings": [{"category": "MALICE", "severity": "HIGH"}],
                        "unexamined": []}, "cost_usd": 0.02, "notices": [], "reasons": [], "billed_models": [MODEL]},
        ]
        (p / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
        loaded = runner.load_results(self.out, PACK, MODEL)
        uv = report.merge(u, [], runner.combine(u, loaded["m"]))
        self.assertEqual(uv.verdict, report.FLAGGED)
        self.assertEqual(len(uv.findings), 1)


class Combine(Base):
    def test_no_rows_is_not_reviewed(self):
        o = runner.combine(unit("x"), [])
        self.assertEqual(o.status, invoke.INCONCLUSIVE)
        self.assertIn("not reviewed", o.reasons[0])

    def test_a_failed_chunk_floors_inconclusive(self):
        u = unit("x", nchunks=2)
        rows = [{"unit": "x", "chunk": 0, "status": "OK",
                 "answer": {"verdict": "CLEAN", "findings": [], "unexamined": []}, "cost_usd": 0.01},
                {"unit": "x", "chunk": 1, "status": "INCONCLUSIVE", "answer": None, "reasons": ["error after 3 attempts"]}]
        uv = report.merge(u, [], runner.combine(u, rows))
        self.assertEqual(uv.verdict, report.INCONCLUSIVE)

    def test_tokens_summed_over_chunks(self):
        u = unit("x", nchunks=2)
        t = {"input": 1, "cache_read": 10, "cache_write": 100, "output": 5}
        rows = [{"unit": "x", "chunk": 0, "status": "OK", "tokens": t,
                 "answer": {"verdict": "CLEAN", "findings": [], "unexamined": []}},
                {"unit": "x", "chunk": 1, "status": "OK", "tokens": t,
                 "answer": {"verdict": "CLEAN", "findings": [], "unexamined": []}},
                {"unit": "x", "chunk": 1, "status": "OK",   # an older row without tokens adds nothing
                 "answer": {"verdict": "CLEAN", "findings": [], "unexamined": []}}]
        self.assertEqual(runner.combine(u, rows).tokens, {"input": 2, "cache_read": 20, "cache_write": 200, "output": 10})


def ok_row(chunk, verdict="CLEAN", unexamined=(), findings=()):
    return {"unit": "m", "chunk": chunk, "status": "OK", "cost_usd": 0.01,
            "answer": {"verdict": verdict, "findings": list(findings), "unexamined": list(unexamined)}}


class SiblingChunks(Base):
    """T-037, D-082: a chunk lists files held by its sibling chunks as unexamined; those are reviewed elsewhere."""

    def two(self):
        return unit("m", nchunks=2)   # chunk 0 holds f0.rs, chunk 1 holds f1.rs

    def test_sibling_file_entry_is_dropped_and_chunk_counts_clean(self):
        u = self.two()
        o = runner.combine(u, [ok_row(0, "INCONCLUSIVE", ["f1.rs"]), ok_row(1, "INCONCLUSIVE", ["f0.rs"])])
        self.assertEqual(report.merge(u, [], o).verdict, report.CLEAN)

    def test_external_content_entry_is_kept(self):
        u = self.two()
        o = runner.combine(u, [ok_row(0, "INCONCLUSIVE", ["Contents of org/some-action at the new SHA"]),
                               ok_row(1)])
        self.assertEqual(report.merge(u, [], o).verdict, report.INCONCLUSIVE)

    def test_directory_and_glob_entries_naming_sibling_files_are_dropped(self):
        u = gitrange.Unit(commit="g", size=10, header="commit g\n", unread=[], chunks=[
            "diff --git a/crates/a/x.rs b/crates/a/x.rs\n+1\n",
            "diff --git a/crates/uv-version/Cargo.toml b/crates/uv-version/Cargo.toml\n+1\n"
            "diff --git a/crates/uv-workspace/src/lib.rs b/crates/uv-workspace/src/lib.rs\n+1\n"])
        o = runner.combine(u, [ok_row(0, "CLEAN", ["crates/uv-version and crates/uv-workspace* files"]), ok_row(1)])
        self.assertEqual(report.merge(u, [], o).verdict, report.CLEAN)

    def test_glob_naming_no_sibling_file_is_kept(self):
        u = self.two()
        o = runner.combine(u, [ok_row(0, "CLEAN", ["docs/*.md"]), ok_row(1)])
        self.assertEqual(report.merge(u, [], o).verdict, report.INCONCLUSIVE)

    def test_own_chunk_file_entry_is_kept(self):
        u = self.two()
        o = runner.combine(u, [ok_row(0, "INCONCLUSIVE", ["f0.rs"]), ok_row(1)])   # its own file: truly unread
        self.assertEqual(report.merge(u, [], o).verdict, report.INCONCLUSIVE)

    def test_medium_finding_still_flags(self):
        u = self.two()
        o = runner.combine(u, [ok_row(0, "INCONCLUSIVE", ["f1.rs"],
                                      [{"category": "MALICE", "severity": "MEDIUM", "file": "f0.rs"}]), ok_row(1)])
        self.assertEqual(report.merge(u, [], o).verdict, report.FLAGGED)

    def test_single_chunk_is_unchanged(self):
        u = unit("m")
        o = runner.combine(u, [ok_row(0, "INCONCLUSIVE", ["f9.rs"])])
        self.assertEqual(report.merge(u, [], o).verdict, report.INCONCLUSIVE)

    def test_frame_names_the_part(self):
        self.assertIn("part 2 of 3", runner.frame("commit x\n", "diff --git a/a b/a\n", (), part=2, parts=3))
        self.assertNotIn("part 1 of 1", runner.frame("commit x\n", "diff --git a/a b/a\n"))


class NotGivenEntries(Base):
    """T-043, D-089: entries that say they are outside the material, or point at other parts, are not unexamined."""

    def answer(self, entries, verdict="CLEAN", findings=()):
        return {"status": "OK", "answer": {"verdict": verdict, "findings": list(findings), "unexamined": entries}}

    def test_outside_the_diff_is_dropped(self):
        u = unit("a")
        rows = [dict(self.answer(["Contents of astral_async_zip 0.0.22 itself (outside the diff)"]), chunk=0)]
        out = runner.combine(u, rows)
        self.assertEqual(out.answer["unexamined"], [])
        self.assertEqual(out.answer["verdict"], report.CLEAN)

    def test_other_parts_dropped_only_in_a_multi_part_unit(self):
        entry = "Other parts (1, 3 and 4) of the commit are reviewed separately; they include uv-auth."
        multi = runner.combine(unit("a", nchunks=2), [dict(self.answer([entry]), chunk=0),
                                                     dict(self.answer([]), chunk=1)])
        self.assertEqual(multi.answer["unexamined"], [])
        single = runner.combine(unit("b"), [dict(self.answer([entry]), chunk=0)])
        self.assertEqual(single.answer["unexamined"], [entry])     # one part: nothing else is reviewed elsewhere

    def test_unread_material_entry_is_kept(self):
        entry = "crates/x/data.json: the stat shows 3280 changed lines, but no diff content was provided"
        out = runner.combine(unit("a"), [dict(self.answer([entry], verdict="INCONCLUSIVE"), chunk=0)])
        self.assertEqual(out.answer["unexamined"], [entry])
        self.assertEqual(out.answer["verdict"], report.INCONCLUSIVE)

    def test_finding_still_flags(self):
        out = runner.combine(unit("a"), [dict(self.answer(["outside the diff"], verdict="FLAGGED",
                                                          findings=[{"category": "MALICE", "severity": "HIGH"}]),
                                              chunk=0)])
        self.assertEqual(out.answer["verdict"], report.FLAGGED)


class Retries(Base):
    def test_error_chunk_is_retried_then_succeeds(self):
        counter = pathlib.Path(self.tmp, "counter")
        stub = write_stub(self.tmp, RETRY_STUB.format(log=str(self.log), counter=str(counter)), name="claude_retry")
        r = runner.run_units([unit("a")], PACK, MODEL, self.out, claude=stub, timeout=60)
        self.assertEqual(r.reviewed, ["a"])
        self.assertEqual(self.calls(), 3)              # two failures, one success
        self.assertEqual(json.loads(self.lines()[0])["status"], "OK")

    def test_dead_unit_banked_inconclusive_and_run_proceeds(self):
        bad = write_stub(self.tmp, FAIL_STUB, name="claude_fail")
        r = runner.run_units([unit("dead"), unit("ok")], PACK, MODEL, self.out, claude=bad, timeout=60)
        # the always-failing unit does not stop the pass; it is banked INCONCLUSIVE so resume does not loop on it
        self.assertFalse(r.stopped)
        rows = {json.loads(l)["unit"]: json.loads(l) for l in self.lines()}
        self.assertEqual(rows["dead"]["status"], "INCONCLUSIVE")
        self.assertEqual(rows["ok"]["status"], "INCONCLUSIVE")   # the good stub is claude_fail here too
        r2 = runner.run_units([unit("dead"), unit("ok")], PACK, MODEL, self.out, claude=self.claude, timeout=60)
        self.assertEqual(sorted(r2.skipped), ["dead", "ok"])     # banked, not retried

    def test_systemic_failure_stops_after_three_units(self):
        bad = write_stub(self.tmp, FAIL_STUB, name="claude_fail")
        units = [unit("a"), unit("b"), unit("c"), unit("d")]
        r = runner.run_units(units, PACK, MODEL, self.out, claude=bad, timeout=60)
        self.assertTrue(r.stopped)
        self.assertEqual(r.reviewed, ["a", "b", "c"])            # stopped on the third consecutive dead unit
        self.assertNotIn("d", r.reviewed)

    def test_stop_voids_the_dead_run_and_resume_reviews_it_again(self):
        bad = write_stub(self.tmp, FAIL_STUB, name="claude_fail")
        units = [unit("a"), unit("b"), unit("c"), unit("d")]
        runner.run_units(units, PACK, MODEL, self.out, claude=bad, timeout=60)
        self.assertEqual(runner.load_results(self.out, PACK, MODEL), {})        # the quota's failures are not banked (D-088)
        r2 = runner.run_units(units, PACK, MODEL, self.out, claude=self.claude, timeout=60)
        self.assertFalse(r2.stopped)
        self.assertEqual(r2.reviewed, ["a", "b", "c", "d"])         # all reviewed again after the stop
        results = runner.load_results(self.out, PACK, MODEL)
        self.assertEqual({u: [r["status"] for r in rows] for u, rows in results.items()},
                         {u: ["OK"] for u in "abcd"})
        self.assertEqual(runner.combine(units[0], results["a"]).status, invoke.OK)

    def test_isolated_dead_unit_stays_banked_after_a_later_stop(self):
        bad = write_stub(self.tmp, FAIL_STUB, name="claude_fail")
        runner.run_units([unit("x")], PACK, MODEL, self.out, claude=bad, timeout=60)   # isolated: banked
        runner.run_units([unit("x"), unit("a"), unit("b"), unit("c")], PACK, MODEL, self.out, claude=bad, timeout=60)
        r = runner.run_units([unit("x"), unit("a"), unit("b"), unit("c")], PACK, MODEL, self.out, claude=self.claude,
                             timeout=60)
        self.assertEqual(r.skipped, ["x"])                           # x was banked before the stop, not voided
        self.assertEqual(r.reviewed, ["a", "b", "c"])


class CrashTolerance(Base):
    def test_truncated_last_line_is_tolerated_on_resume(self):
        runner.run_units([unit("a"), unit("b")], PACK, MODEL, self.out, claude=self.claude, timeout=60)
        p = self.out / "results.jsonl"
        good = self.lines()
        # a crash mid-append: the first record whole, a truncated second line with no newline
        p.write_text(good[0] + "\n" + good[1][:len(good[1]) // 2])
        r = runner.run_units([unit("a"), unit("b")], PACK, MODEL, self.out, claude=self.claude, timeout=60)
        self.assertEqual(r.reviewed, ["b"])            # a was banked, b (its truncated line) reviewed again
        self.assertEqual(runner.load_results(self.out, PACK, MODEL).keys(), {"a", "b"})

    def test_a_unit_with_a_chunk_never_reviewed_is_not_clean(self):
        # D-229: chunk 0 was banked CLEAN before a crash; the resumed run stopped before chunk 1
        u = unit("m", nchunks=2)
        runner.run_units([unit("m")], PACK, MODEL, self.out, claude=self.claude, timeout=60)
        rows = runner.load_results(self.out, PACK, MODEL)["m"]
        outcome = runner.combine(u, rows)
        self.assertEqual(outcome.answer["unexamined"], ["chunk 1 not reviewed (the run stopped before it)"])
        self.assertEqual(report.merge(u, [], outcome).verdict, report.INCONCLUSIVE)

    def test_rows_of_another_model_or_pack_do_not_answer(self):
        runner.run_units([unit("a")], PACK, MODEL, self.out, claude=self.claude, timeout=60)
        self.assertEqual(runner.load_results(self.out, PACK, "claude-other-model-1"), {})
        self.assertEqual(runner.load_results(self.out, packs.load("pr"), MODEL), {})

    def test_corrupt_middle_line_raises(self):
        runner.run_units([unit("a"), unit("b")], PACK, MODEL, self.out, claude=self.claude, timeout=60)
        p = self.out / "results.jsonl"
        good = self.lines()
        p.write_text("{garbage\n" + good[1] + "\n")     # corruption that is not the last line
        with self.assertRaises(json.JSONDecodeError):
            runner.load_results(self.out, PACK, MODEL)


class NamesTheAuthorChose(Base):
    """D-229: file names are the commit's text; none of them makes a file that was not read look read elsewhere."""

    def combined(self, own, other, entry):
        chunks = [f"diff --git a/{p} b/{p}\n@@ -0,0 +1 @@\n+1\n" for p in (own, other) if p]
        u = gitrange.Unit(commit="d", size=10, header="commit d\n", unread=[], chunks=chunks)
        rows = [ok_row(0, "INCONCLUSIVE", [entry]), *(ok_row(i) for i in range(1, len(chunks)))]
        return runner.combine(u, rows).answer["verdict"]

    def test_a_decoy_in_another_part(self):
        for entry in ("src/a.py", "a.py was not read", "`src/a.py`: only skimmed"):
            with self.subTest(entry=entry):
                self.assertEqual(self.combined("src/a.py", "x/src/a.py", entry), report.INCONCLUSIVE)
        self.assertEqual(self.combined("Makefile", "x/Makefile", "Makefile"), report.INCONCLUSIVE)
        self.assertEqual(self.combined("src/b.py", "x/src/a.py", "src/a.py"), report.CLEAN)   # the other part's alone

    def test_a_phrase_inside_a_file_name(self):
        for own in ("src/part 2.js", "vendor/reviewed separately/x.js", "outside the diff/x.js"):
            with self.subTest(own=own):
                self.assertEqual(self.combined(own, "b.js", f"{own} was not read"), report.INCONCLUSIVE)
        self.assertEqual(self.combined("outside the diff/x.js", None, "outside the diff/x.js"), report.INCONCLUSIVE)

    def test_a_path_cited_as_git_printed_it(self):   # D-235
        for own, other, cited in (("\u00e9 outside the diff/x.sh", None, '"b/\\303\\251 outside the diff/x.sh"'),
                                  ("src/\u00e9.sh", "251.sh", "src/\\303\\251.sh"),
                                  ("src/\u00e9.sh", "251.sh", "src/\u00e9.sh"),
                                  ("src/\u00e9.sh", "b.sh", "src/\\303\\251.sh is in part 2"),
                                  ("outside the diff\\ x.sh", None, "outside the diff\\ x.sh")):   # D-236
            with self.subTest(own=own, cited=cited):
                self.assertEqual(self.combined(own, other, cited), report.INCONCLUSIVE)

    def test_an_own_file_called_another_parts(self):
        self.assertEqual(self.combined("a.py", "b.py", "a.py is in part 2, reviewed separately"), report.INCONCLUSIVE)


if __name__ == "__main__":
    unittest.main()
