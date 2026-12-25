"""Tests for fuguhiki/own/check.py (T-183, D-267): a finding goes into a call as a claim, without what others said of it; its
answer is a note and changes no status; and every way in which an answer cannot be relied on makes it UNSURE: a line that has
moved, a call that was stopped or failed, no answer or two, a file outside the copy, a quote that is not there. A synthetic
repo is built at test time and a stub stands in for the CLI; no model call."""
import contextlib
import io
import json
import os
from unittest import mock

from fuguhiki import cli, invoke
from fuguhiki.own import check, profile, review, store
from tests import test_review as base

QUOTE = "return subprocess.run(f'convert {name} out.png', shell=True)"
DEFENCE = "name = request.args['file']"


def answers(*items, notice=False):
    """The CLI's events for one call that gives `items`, dicts over a REAL answer to claim 1."""
    full = [{"n": 1, "answer": "REAL", "severity": "HIGH", "file": "app/convert.py", "lines": QUOTE, "reason": "it does", **item}
            for item in items]
    stop = [{"type": "system", "subtype": "informational", "content": "Model safeguards stopped the response"}] if notice else []
    return json.dumps([{"type": "system", "subtype": "init"}, *stop,
                       {"type": "result", "subtype": "success", "is_error": False, "modelUsage": {base.MODEL: {}},
                        "usage": {"input_tokens": 1000, "output_tokens": 3}, "structured_output": {"answers": full}}])


class Check(base.Base):
    def setUp(self):
        super().setUp()
        self.repo, self.base, self.head = base.make_repo(self.tmp)
        self.st = store.Store(self.tmp / "store")
        (self.st.root / "profiles" / "demo.toml").write_text(f'name = "demo"\nrepo = "{self.repo}"\nexposure = "network"\n')
        self.prof = self.st.profiles()[0]
        self.log = self.tmp / "prompts.log"
        self.ids = [self.finding()]

    def finding(self, line=QUOTE, file="app/convert.py", head=None, **more):
        row = self.st.record("demo", {"check": "review", "tool": "claude -p", "tool_version": base.MODEL, "severity": "MEDIUM",
                                      "file": file, "lines": [line], "detail": {
                                          "category": "COMMAND", "attacker": "web page", "quoted": True,
                                          "explanation": "a request reaches the program's arguments"}, **more})
        self.st.log_review("demo", {"head": head or self.head, "finding_ids": [row["id"]]})
        return row["id"]

    def run_check(self, output, **how):
        path = self.tmp / "claude"
        path.write_text(base.STUB.format(log=str(self.log), output=output))
        path.chmod(0o755)
        return check.run(self.st, self.prof, base.MODEL, claude=str(path), timeout=30, **{"wrap": base.no_sandbox, **how})

    def note(self, fid=None):
        row = next(r for r in self.st.findings("demo") if r["id"] == (fid or self.ids[0]))
        return check.notes(row)[-1], row

    def test_a_name_that_no_system_takes_ends_nothing(self):
        """A row stored before D-272: `git` was started with it, which Python refuses with an error nobody caught."""
        for name in ("app/a\0b.py", "a" * 200_000):
            fid = self.finding(file=name)
            parts, moved = check.plan(self.st, self.prof, [fid, *self.ids])
            self.assertEqual([len(part.rows) for part in parts], [1])
            self.assertEqual([(row["id"], "holds no such file" in why) for row, why in moved], [(fid, True)])

    def test_an_answer_is_a_note_and_changes_no_status(self):
        for answer in ({}, {"answer": "WRONG", "severity": "NONE", "lines": DEFENCE, "reason": "it is a fixed list"}):
            rows, moved = self.run_check(answers(answer), ids=self.ids)
            note, row = self.note()
            self.assertEqual((note["verdict"], note["head"], row["status"], row.get("verdict"), moved),
                             (answer.get("answer", "REAL"), self.head, "open", None, []))
            self.assertEqual(note["severity"], answer.get("severity", "HIGH"))
            self.assertEqual(rows[0]["answers"], {self.ids[0]: note["verdict"]})
        log = self.st.root / "reviews" / "demo"
        self.assertEqual(len(self.st.reviews("demo", log=check.LOG)), 2)
        self.assertEqual({os.stat(p).st_mode & 0o777 for p in log.iterdir()}, {0o600})

    def test_the_call_is_not_told_what_others_said(self):
        self.st.set_verdict("demo", self.ids[0], "not-a-bug", "ANSWERED-BEFORE")
        self.st.annotate("demo", self.ids[0], {"call": "check", "verdict": "REAL", "reason": "NOTED-BEFORE"})
        self.run_check(answers({}), ids=self.ids)
        sent = self.log.read_text()
        self.assertIn("claim: a request reaches the program's arguments", sent)
        self.assertIn("Claim 1:\n<<DATA ", sent)
        for word in ("ANSWERED-BEFORE", "NOTED-BEFORE", "MEDIUM", "not-a-bug", "CLAIM-CANARY"):
            self.assertNotIn(word, sent)

    def test_a_line_that_has_moved_is_unsure_and_costs_no_call(self):
        (self.repo / "app" / "convert.py").write_text("def convert(request):\n    return None\n")
        later = base.commit(self.repo, "gone")
        rows, moved = self.run_check("never called", ids=self.ids, pin="HEAD")
        self.assertEqual((rows, len(moved), self.log.exists()), ([], 1, False))
        self.assertEqual(self.note()[0]["verdict"], check.UNSURE)
        self.assertIn(f"not in the file at {later[:12]}", self.note()[0]["reason"])
        self.assertIn("holds no such file", check.plan(self.st, self.prof, self.ids, self.base)[1][0][1])

    def test_a_stopped_call_and_a_failed_one_are_unsure_and_made_once(self):
        for output, why in ((answers({}, notice=True), "safeguard stop"), ("not json", "not JSON")):
            before = self.log.read_text().count("=====") if self.log.exists() else 0
            rows, _ = self.run_check(output, ids=self.ids)
            self.assertNotEqual(rows[0]["status"], invoke.OK)
            self.assertEqual((self.note()[0]["verdict"], self.log.read_text().count("=====") - before), (check.UNSURE, 1))
            self.assertIn(why, self.note()[0]["reason"])

    def test_an_answer_that_cannot_be_checked_is_unsure(self):
        secret = self.tmp / "outside.py"
        secret.write_text(QUOTE + "\n")
        for item in ({"file": str(secret)}, {"file": "../outside.py"}, {"file": "app/none.py"}, {"file": "app"},
                     {"lines": "return safe(name)"}, {"lines": " \n "}, {"n": 2}):
            self.run_check(answers(item), ids=self.ids)
            self.assertEqual((self.note()[0]["verdict"], self.note()[0]["severity"]), (check.UNSURE, "NONE"), item)
        self.run_check(answers({}, {"answer": "WRONG"}), ids=self.ids)
        self.assertEqual(self.note()[0]["reason"], "2 answers for this claim")
        self.run_check(answers({"file": "/work/tree/app/convert.py"}), ids=self.ids)
        self.assertEqual((self.note()[0]["verdict"], self.note()[0]["file"]), (check.REAL, "app/convert.py"))

    def test_a_limit_ends_the_run_before_the_next_call(self):
        more = [self.finding(line) for line in ("import subprocess", "def convert(request):", DEFENCE, "name = ", "request.args",
                                                "convert")]
        parts, _ = check.plan(self.st, self.prof)
        self.assertEqual([len(p.rows) for p in parts], [check.CLAIMS, len(more) + 1 - check.CLAIMS])
        progress = review.Progress(limit=1500)
        rows, _ = self.run_check(answers({}), progress=progress)
        self.assertEqual((len(rows), bool(progress.stopped)), (1, True))
        self.assertEqual(sum(bool(check.notes(r)) for r in self.st.findings("demo")), check.CLAIMS)
        self.assertEqual(len(check.plan(self.st, self.prof)[0]), 1)   # what is left, without an answer yet

    def test_the_commit_is_the_one_of_the_newest_call_or_the_pin(self):
        self.assertEqual(check.plan(self.st, self.prof)[0][0].head, self.head)
        self.st.log_review("demo", {"head": self.base, "finding_ids": []})
        scanner = self.st.record("demo", {"check": "shell", "tool": "shellcheck", "tool_version": "1", "severity": "LOW",
                                          "file": "app/server.py", "lines": ["SC2034 at line 1: unused"]})["id"]
        with self.assertRaisesRegex(check.CheckError, "--pin"):
            check.plan(self.st, self.prof, [scanner])
        parts, moved = check.plan(self.st, self.prof, [scanner], "HEAD")
        self.assertEqual((parts[0].head, moved), (self.head, []))
        self.assertIn("found by: the scanner shellcheck", parts[0].prompt)
        for ids, why in ((["0" * 16], "no finding"), ([], "without a second look")):
            if not ids:
                self.run_check(answers({}))
            with self.assertRaisesRegex(check.CheckError, why):
                check.plan(self.st, self.prof, ids)

    def test_a_script_under_spikes_is_in_the_copy_for_its_own_finding_only(self):
        (self.repo / "spikes" / "s1" / "run.sh").write_text("echo $x\n")
        (self.repo / "spikes" / "s1" / "other.sh").write_text("echo\n")
        head = base.commit(self.repo, "a spike")
        seen, fid = [], self.finding("echo $x", "spikes/s1/run.sh", head)

        def wrap(tree, command):
            seen.append(sorted(p.name for p in (tree / "spikes").rglob("*") if p.is_file()) if (tree / "spikes").exists() else [])
            return command
        self.run_check(answers({"file": "spikes/s1/run.sh", "lines": "echo $x"}), ids=[fid], wrap=wrap)
        self.run_check(answers({}), ids=self.ids, wrap=wrap)
        self.assertEqual(seen, [["run.sh"], []])
        for path, code in (("spikes/s1/RESULTS.md", False), ("spikes/s1/out.json", False), ("app/x.sh", False),
                           ("spikes/.claude/settings.json", False), ("spikes/CLAUDE.md", False), ("spikes/a.py", True)):
            self.assertEqual(review.is_spike_code(path), code, path)

    def test_what_is_meant_to_be_so_is_told_to_both(self):
        arch = profile.Profile(name="demo", repo="/x", exposure="strangers-input", pack="distro-tools", fork=True)
        said = "makepkg runs the code of a PKGBUILD as the calling user"
        self.assertIn(said, check.load_pack(arch)[0])
        self.assertNotIn(said, check.load_pack(self.prof)[0])
        self.assertIn("a fork of upstream code", check.prompt_of(arch, []))

    def main(self, *extra, output=None):
        out, err, made = io.StringIO(), io.StringIO(), check.run
        path = self.tmp / "claude"
        path.write_text(base.STUB.format(log=str(self.log), output=output or answers({})))
        path.chmod(0o755)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.object(
                check, "run", lambda *a, **k: made(*a, **k, claude=str(path), wrap=base.no_sandbox)):
            code = cli.main(["own", *extra, "--profile", "demo", "--store", str(self.st.root)])
        return code, out.getvalue(), err.getvalue()

    def test_the_command_prints_ids_and_answers_and_show_has_the_reason(self):
        code, out, _ = self.main("check", "--model", base.MODEL, "--plan")
        self.assertEqual((code, self.log.exists()), (0, False))
        self.assertIn("demo: 1 call(s) over 1 finding(s); 0 UNSURE without a call", out)
        code, out, err = self.main("check", "--model", base.MODEL)
        self.assertEqual((code, err), (0, ""))
        self.assertIn(f"  {self.ids[0]} REAL", out)
        self.assertIn("billing: ", out)
        self.assertNotIn("it does", out)
        self.assertIn(f"second look: REAL HIGH at {self.head[:12]}\n", self.main("show")[1])
        self.assertIn("        it does\n", self.main("show", "--full")[1])
        self.assertEqual(self.main("check", "--model", base.MODEL)[0], 2)   # nothing left to look at
        self.assertEqual(self.main("check", "--model", base.MODEL, "--id", self.ids[0], output="x")[0], 1)
        self.assertEqual(self.main("check", "--model", "opus", "--id", self.ids[0])[0], 2)

