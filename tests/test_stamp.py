"""Tests for fuguhiki/own/stamp.py (T-033, D-113): the gate blocks on an open finding of any severity, a floor sweep
not at the pin or with a check that did not run, and a commit the review did not cover OK; a triaged project is
stamped (0600 files, counts only); verify holds a committed stamp, allows later commits that touch only the stamp and
`.release-check`, and fails on a forged mac, a stamp missing from the store and any other later change; only reviews on
the release model count (D-171). Synthetic repos and store; no scanner or model runs."""
import contextlib
import io
import os
import pathlib
import shutil
import subprocess
import tempfile
import tomllib
import unittest

from fuguhiki import cli, gitrange
from fuguhiki.own import review, stamp, status, store

MODEL = stamp.RELEASE_MODEL
OTHER = "claude-sonnet-5-5"
SECRET_TEXT = "SYNTHETIC-FINDING-TEXT-9c2e"


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                          env=gitrange.git_env()).stdout.decode().strip()


def commit(repo, message):
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", message)
    return git(repo, "rev-parse", "HEAD")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-stamp-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.repo = self.tmp / "repo"
        (self.repo / "app").mkdir(parents=True)
        (self.repo / "app" / "server.py").write_text("def handle(request):\n    return 'ok'\n")
        git(self.tmp, "init", "-q", str(self.repo))
        self.first = commit(self.repo, "first")
        (self.repo / "app" / "server.py").write_text("def handle(request):\n    return 'ok!'\n")
        self.head = commit(self.repo, "second")
        self.st = store.Store(self.tmp / "store")
        (self.st.root / "profiles" / "demo.toml").write_text(
            f'name = "demo"\nrepo = "{self.repo}"\nexposure = "local"\n')
        self.prof = self.st.profiles()[0]

    def sweep(self, pin=None, check_status="ran"):
        self.st.mark_sweep("demo", pin=pin or self.head, checks={
            "gitleaks": {"version": "8.30.1-1", "status": "ran"},
            "shellcheck": {"version": "0.11.0-157", "status": check_status}})

    def reviewed(self, commits=None, status_="OK", files=1, model=MODEL, run="r1"):
        self.st.log_review("demo", {"run": run, "when": "2026-10-22T00:00:00Z", "head": self.head, "whole": True,
                                    "commits": commits or [self.first, self.head], "status": status_, "files": files,
                                    "not_shown": 0, "model": model})

    def finding(self, severity):
        return self.st.record("demo", {"check": "review", "tool": "claude -p", "tool_version": MODEL,
                                       "severity": severity, "file": "app/server.py",
                                       "lines": [f"{SECRET_TEXT} {severity}"]})["id"]

    def ready(self):
        self.sweep()
        self.reviewed()
        fid = self.finding("LOW")
        self.st.set_status("demo", fid, "accepted", "synthetic: hardening only")
        self.st.set_status("demo", self.finding("HIGH"), "fixed")


class Gate(Base):
    def test_empty_store_lists_every_condition(self):
        sha, unmet, _ = stamp.gate(self.st, self.prof, "HEAD")
        self.assertEqual(sha, self.head)
        self.assertEqual(len(unmet), 2, unmet)
        self.assertIn("no floor sweep", unmet[0])
        self.assertIn("2 of 2 commit(s) never reviewed", unmet[1])

    def test_open_finding_of_any_severity_blocks(self):
        self.sweep()
        self.reviewed()
        for severity in ("LOW", "HIGH"):
            fid = self.finding(severity)
            _, unmet, _ = stamp.gate(self.st, self.prof, "HEAD")
            self.assertEqual(unmet, [(f"open findings: {severity} 1; each is fixed or accepted with a written reason "
                                      "(D-113)")])
            self.st.set_status("demo", fid, "fixed")
        self.assertEqual(stamp.gate(self.st, self.prof, "HEAD")[1], [])

    def test_sweep_elsewhere_or_not_run_blocks(self):
        self.reviewed()
        self.sweep(pin=self.first)
        self.assertIn("not at the pin", stamp.gate(self.st, self.prof, "HEAD")[1][0])
        self.sweep(check_status="failed")
        self.assertEqual(stamp.gate(self.st, self.prof, "HEAD")[1], ["floor checks that did not run: shellcheck"])

    def test_review_not_ok_or_partial_blocks(self):
        self.sweep()
        self.reviewed(commits=[self.head])
        self.assertIn("1 of 2 commit(s) never reviewed", stamp.gate(self.st, self.prof, "HEAD")[1][0])
        self.reviewed(status_="INCONCLUSIVE")
        self.assertEqual(stamp.gate(self.st, self.prof, "HEAD")[1], ["2 commit(s) whose latest review is not OK"])

    def test_only_reviews_on_the_release_model_count(self):
        self.sweep()
        self.reviewed(model=OTHER, run="s1", files=3)
        self.assertEqual(stamp.gate(self.st, self.prof, "HEAD")[1], [
            f"2 of 2 commit(s) not reviewed on {MODEL} (D-228): run `own review --whole --pin --model {MODEL}`"])
        self.reviewed(run="f1")
        self.assertEqual(stamp.gate(self.st, self.prof, "HEAD")[1], [])
        self.reviewed(model=OTHER, run="s2", status_="INCONCLUSIVE", files=3)
        _, unmet, facts = stamp.gate(self.st, self.prof, "HEAD")
        self.assertEqual(unmet, [])
        self.assertEqual(facts["review"], f"2 commits, 1 files shown, 0 not shown, {MODEL}")
        self.reviewed(run="f2", status_="ERROR", commits=[self.head])
        self.assertEqual(stamp.gate(self.st, self.prof, "HEAD")[1], ["1 commit(s) whose latest review is not OK"])


class RewrittenHistory(Base):
    """T-173, D-257: a range review from an old history covers the new one only when the old one was read."""
    def setUp(self):
        super().setUp()
        self.new = self.rewrite("new", "return 'ok!'  # no name here\n")
        self.sweep(pin=self.new[-1])

    def rewrite(self, branch, line):
        """Two commits that share nothing with what was there before; their ids, the older first."""
        git(self.repo, "checkout", "-q", "--orphan", branch)
        out = []
        for text in ("return 'ok'\n", line):
            (self.repo / "app" / "server.py").write_text("def handle(request):\n    " + text)
            out.append(commit(self.repo, f"{branch} {len(out)}"))
        return out

    def ranged(self, base, new, run="range", status_="OK", model=MODEL):
        self.st.log_review("demo", {"run": run, "when": "2026-12-24T00:00:00Z", "base": base, "head": new[-1],
                                    "whole": False, "commits": new, "status": status_, "files": 1, "not_shown": 0,
                                    "model": model})

    def unmet(self):
        return stamp.gate(self.st, self.prof, "HEAD")[1]

    def test_the_old_history_was_read(self):
        self.reviewed()
        self.ranged(self.head, self.new)
        self.assertEqual(self.unmet(), [])

    def test_the_old_history_was_not_read(self):
        self.ranged(self.head, self.new)
        self.assertEqual(len(self.unmet()), 1, self.unmet())
        self.assertIn("2 of 2 commit(s) read only as the difference to another history", self.unmet()[0])
        self.assertIn(self.head[:12], self.unmet()[0])

    def test_the_old_history_was_read_in_part_or_on_another_model_or_not_ok(self):
        self.ranged(self.head, self.new)
        for old in ({"commits": [self.head]}, {"model": OTHER}, {"status_": "INCONCLUSIVE"}):
            self.reviewed(run=f"old {old}", **old)
            self.assertEqual(len(self.unmet()), 1, (old, self.unmet()))
            self.assertIn("read only as the difference", self.unmet()[0])

    def test_the_old_commit_is_not_in_the_repository(self):
        self.reviewed(commits=["e" * 40])
        self.ranged("e" * 40, self.new)
        self.assertIn("read only as the difference", self.unmet()[0])

    def test_a_history_rewritten_twice(self):
        self.reviewed()
        newer = self.rewrite("newer", "return 'ok!'  # still none\n")
        self.sweep(pin=newer[-1])
        self.ranged(self.new[-1], newer, run="second")
        self.assertIn("read only as the difference", self.unmet()[0])
        self.ranged(self.head, self.new, run="first")
        self.assertEqual(self.unmet(), [])

    def test_a_whole_read_of_the_new_history_needs_no_old_one(self):
        self.reviewed(commits=self.new)
        self.ranged(self.head, self.new)
        self.assertEqual(self.unmet(), [])

    def test_a_failed_read_of_the_difference_still_blocks(self):
        self.reviewed(commits=self.new)
        self.ranged(self.head, self.new, status_="ERROR")
        self.assertEqual(self.unmet(), ["2 commit(s) whose latest review is not OK"])

    def test_a_plain_range_counts_as_before(self):
        self.reviewed(commits=self.new[:1])
        self.ranged(self.new[0], self.new[1:])
        self.assertEqual(self.unmet(), [])


class InParts(Base):
    """T-189, D-261: reads of named files add up to a read of the whole tree, file by file."""
    def setUp(self):
        super().setUp()
        self.third = self.write("third", **{"app/other.py": "x = 1\n", "tool/a.py": "a = 1\n", "tool/b.py": "b = 1\n"})

    def write(self, message, **files):
        for name, text in files.items():
            (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / name).write_bytes(text if isinstance(text, bytes) else text.encode())
        sha = commit(self.repo, message)
        self.sweep(pin=sha)
        return sha

    def part(self, *paths, head=None, run=None, status_="OK", model=MODEL, pack="own", parts=1):
        self.st.log_review("demo", {
            "run": run or f"part {len(self.st.reviews('demo'))}", "when": "2026-12-25T00:00:00Z", "base": "4b825dc",
            "head": head or self.third, "whole": False, "paths": list(paths), "commits": [], "status": status_, "files": 1,
            "not_shown": 0, "model": model, "pack": pack, "part": 1, "parts": parts})

    def ranged(self, base, new, status_="OK", run=None):
        commits = git(self.repo, "rev-list", f"{base}..{new}").split()
        self.st.log_review("demo", {
            "run": run or f"range {base}", "when": "2026-12-25T00:00:00Z", "base": base, "head": new, "whole": False,
            "commits": commits, "status": status_, "files": 1, "not_shown": 0, "model": MODEL})

    def unmet(self):
        return "\n".join(stamp.gate(self.st, self.prof, "HEAD")[1])

    def test_parts_that_hold_every_file_count(self):
        self.part("app/server.py", "tool")
        self.part("app/other.py")
        _, unmet, facts = stamp.gate(self.st, self.prof, "HEAD")
        self.assertEqual(unmet, [])
        self.assertEqual(facts["review"], "3 commits by 2 reads of named files and 0 range runs")

    def test_the_files_that_no_part_held_are_named(self):
        self.part("app/server.py")
        self.assertIn("3 of 3 commit(s) never reviewed", self.unmet())
        self.assertIn("3 file(s) that no part held, by the names `own review --files` takes: app/other.py, tool (2 files)",
                      self.unmet())
        self.part("app/other.py", "tool/a.py")
        self.assertIn("1 file(s) that no part held, by the names `own review --files` takes: tool/b.py", self.unmet())

    def test_parts_at_different_commits(self):
        self.part("app", "tool")
        fourth = self.write("fourth", **{"tool/new.py": "n = 1\n"})
        self.part("tool/new.py", head=fourth)
        self.assertEqual(self.unmet(), "")

    def test_a_file_that_changed_since_needs_the_range(self):
        self.part("app", "tool")
        fourth = self.write("fourth", **{"tool/a.py": "a = 2\n"})
        self.assertIn(f"1 file(s) changed after they were read\n  `own review --unread --pin {fourth[:12]}` reads these", self.unmet())
        self.ranged(self.third, fourth, status_="ERROR", run="bad")
        self.assertIn("changed after they were read", self.unmet())
        self.ranged(self.third, fourth)
        self.assertEqual(self.unmet(), "")

    def test_ranges_follow_one_another_in_any_order(self):
        self.part("app", "tool")
        fourth = self.write("fourth", **{"tool/a.py": "a = 2\n"})
        fifth = self.write("fifth", **{"tool/a.py": "a = 3\n"})
        self.ranged(fourth, fifth)
        self.assertIn("changed after they were read", self.unmet())
        self.ranged(self.third, fourth)
        self.assertEqual(self.unmet(), "")

    def test_a_line_that_was_away_when_the_file_was_read(self):
        """The range over all of it shows nothing of the line, and neither did the part."""
        without = self.write("without", **{"tool/a.py": "\n"})
        self.part("app", "tool", head=without)
        back = self.write("back", **{"tool/a.py": "a = 1\n"})
        self.ranged(self.third, back)
        self.assertIn("1 file(s) changed after they were read", self.unmet())
        self.ranged(without, back)
        self.assertEqual(self.unmet(), "")

    def test_a_part_that_did_not_end_ok(self):
        self.part("app")
        for bad in ({"status_": "INCONCLUSIVE"}, {"status_": "ERROR"}, {"parts": 2}):
            self.part("tool", run=f"bad {bad}", **bad)
            self.assertIn("2 file(s) that no part held, by the names `own review --files` takes: tool (2 files)",
                          self.unmet(), bad)
            self.assertIn(f"the part read by bad {bad} does not count", self.unmet())
        self.part("tool")
        self.assertEqual(self.unmet(), "")
        self.part("tool/a.py", status_="ERROR", run="later")   # as with commits, the latest read counts
        self.assertIn("takes: tool/a.py", self.unmet())

    def test_another_question_or_model_does_not_count(self):
        self.part("app", "tool", pack="lost-data")
        self.part("app", "tool", model=OTHER)
        self.assertNotIn("in parts", self.unmet())
        self.assertIn("3 of 3 commit(s) never reviewed", self.unmet())

    def test_parts_do_not_hide_a_review_that_failed(self):
        self.part("app", "tool")
        self.reviewed(commits=[self.head], status_="INCONCLUSIVE")
        self.assertEqual(self.unmet(), "1 commit(s) whose latest review is not OK")

    def test_a_history_rewritten_after_the_parts(self):
        self.part("app", "tool")
        git(self.repo, "checkout", "-q", "--orphan", "new")
        new = self.write("all of it", **{"tool/a.py": "a = 1  # no name here\n"})
        self.assertEqual(stamp.unread(self.st, self.prof, new), {"tool/a.py": self.third})
        self.ranged(self.third, new)
        self.assertEqual(self.unmet(), "")

    def test_a_part_from_a_commit_that_is_gone(self):
        self.part("app", "tool", head="e" * 40, run="gone")
        self.assertIn("the part read by gone does not count: its commit is not in this repository", self.unmet())

    def test_what_a_whole_read_leaves_out_is_not_asked_for(self):
        self.part("app", "tool")
        self.write("more", **{"uv.lock": "version = 1\n", "docs/plan.md": "a plan\n", "LICENSE": "MIT\n",
                              "logo.png": b"\x89PNG\0\1\2\3" * 50})
        self.assertEqual(self.unmet(), "")
        self.write("a script with one NUL byte", **{"tool/run.sh": b"#!/bin/sh\n# \0\nid\n"})
        self.assertIn("takes: tool/run.sh", self.unmet())

    def test_a_file_that_no_read_showed_is_not_read_when_it_runs(self):
        """D-272: the read left it out as a licence or a binary, and the range over the change shows its new mode alone."""
        padded = b"# " + bytes(5000) + b"\nid\n"
        fourth = self.write("fourth", **{"LICENSE": "MIT\nid\n", "bin/pad": padded})
        self.part("app", "tool", "bin", head=fourth)
        self.assertEqual(self.unmet(), "")
        for name in ("LICENSE", "bin/pad"):
            (self.repo / name).chmod(0o755)
        fifth = self.write("fifth")
        self.ranged(fourth, fifth)
        self.assertIn("2 file(s) that no part held, by the names `own review --files` takes: LICENSE, bin", self.unmet())
        self.part("LICENSE", "bin", head=fifth)
        self.assertEqual(self.unmet(), "")

    def test_a_failed_read_takes_back_what_a_range_showed(self):
        """D-272: the ranges were added up after all runs, so one before the failed read brought its file back."""
        self.part("app", "tool")
        fourth = self.write("fourth", **{"tool/new.py": "n = 1\n"})
        self.ranged(self.third, fourth, run="first range")
        self.assertEqual(self.unmet(), "")
        self.part("tool/new.py", head=fourth, status_="ERROR", run="failed")
        self.assertIn("takes: tool/new.py", self.unmet())
        self.assertIn("the part read by failed does not count", self.unmet())
        self.ranged(self.third, fourth, run="later range")
        self.assertEqual(self.unmet(), "")
        self.part("tool/new.py", head=fourth, status_="ERROR", run="failed")   # gone on with after that range, and failed again
        self.assertIn("takes: tool/new.py", self.unmet())
        self.part("tool/new.py", head=fourth, run="failed")
        self.assertEqual(self.unmet(), "")

    def calls(self, *calls, head=None, run="by call", bases=None, parts=None, paths=None):
        """A run whose rows name their files: `calls` are (status, files) or (status, files, {more keys})."""
        for number, (status_, files, *more) in enumerate(calls, 1):
            self.st.log_review("demo", {
                "run": run, "when": "2026-12-27T00:00:00Z", "base": "4b825dc", "head": head or self.third, "whole": False,
                "paths": paths or [name for call in calls for name in call[1]], "commits": [], "status": status_, "shown": files,
                "files": len(files), "over": [], "not_shown": 0, "model": MODEL, "pack": "own", "part": number,
                "parts": parts or len(calls), **({} if bases is None else {"bases": bases}), **(more[0] if more else {})})

    def test_a_finished_call_counts_for_its_files_alone(self):
        """T-237, D-287: a run that met its limit or had a failed call is not lost as a whole."""
        self.calls(("OK", ["app/server.py", "tool/a.py"]), ("ERROR", ["app/other.py"]), parts=3,
                   paths=["app", "tool"])                             # the third call, with tool/b.py, was never made
        self.assertIn("2 file(s) that no part held, by the names `own review --files` takes: app/other.py, tool/b.py", self.unmet())
        self.assertIn("the part read by by call counts for 1 of its 3 calls, the others failed or were not made; `own review "
                      "--resume by call`", self.unmet())
        self.part("app/other.py", "tool/b.py")
        self.assertEqual(self.unmet(), "")                            # the unfinished run is not asked for any more

    def test_a_failed_call_takes_back_its_own_files_and_one_not_made_none(self):
        self.part("app", "tool")
        self.calls(("OK", ["app/server.py"]), ("ERROR", ["tool/a.py"]), parts=3, paths=["app", "tool"])
        self.assertIn("1 file(s) that no part held, by the names `own review --files` takes: tool/a.py", self.unmet())

    def test_a_follow_up_ends_the_call_that_it_completes(self):
        self.part("app")
        self.calls(("OK", ["tool/a.py"]), ("INCONCLUSIVE", ["tool/b.py"]))
        self.assertIn("takes: tool/b.py", self.unmet())
        row = {k: v for k, v in self.st.reviews("demo")[-1].items() if k != "shown"}
        self.st.log_review("demo", dict(row, status="OK", follow_up="abc", files=1))
        self.assertEqual(self.unmet(), "")

    def test_unread_names_the_commit_at_which_each_file_was_last_read(self):
        self.part("app", "tool")
        fourth = self.write("fourth", **{"tool/a.py": "a = 2\n", "tool/b.py": "b = 2\n"})
        self.part("tool/a.py", head=fourth)
        self.write("fifth", **{"tool/a.py": "a = 3\n", "app/new.py": "n = 1\n", "docs/plan.md": "a plan\n"})
        self.assertEqual(stamp.unread(self.st, self.prof, "HEAD"),
                         {"app/new.py": None, "tool/a.py": fourth, "tool/b.py": self.third})
        self.assertIn("  1 file(s) that no part held, by the names `own review --files` takes: app/new.py\n"
                      "  2 file(s) changed after they were read\n  `own review --unread --pin ", self.unmet())

    def test_unread_goes_on_from_a_whole_read_too(self):
        self.reviewed()
        self.assertEqual(stamp.unread(self.st, self.prof, "HEAD"), dict.fromkeys(("app/other.py", "tool/a.py", "tool/b.py")))

    def test_unread_with_nothing_to_read_or_to_go_on_from_says_so(self):
        with self.assertRaisesRegex(review.ReviewError, "no review of demo on .* to go on from"):
            stamp.unread(self.st, self.prof, "HEAD")
        self.part("app", "tool")
        with self.assertRaisesRegex(review.ReviewError, "every file that a review shows was read as it is"):
            stamp.unread(self.st, self.prof, "HEAD")

    def test_what_unread_showed_counts_where_its_old_side_was_read(self):
        self.part("app", "tool")
        fourth = self.write("fourth", **{"tool/a.py": "a = 2\n", "app/new.py": "n = 1\n"})
        self.calls(("OK", ["app/new.py", "tool/a.py"]), head=fourth, bases={self.third: ["tool/a.py"]})
        self.assertEqual(self.unmet(), "")
        self.part("tool/a.py", status_="ERROR", run="later")          # at the old commit: the change alone says too little now
        self.assertIn("1 file(s) that no part held, by the names `own review --files` takes: tool/a.py", self.unmet())

    def test_unread_since_a_commit_that_is_gone_counts_for_the_whole_files_alone(self):
        self.part("app", "tool")
        fourth = self.write("fourth", **{"tool/a.py": "a = 2\n", "app/new.py": "n = 1\n"})
        self.calls(("OK", ["app/new.py", "tool/a.py"]), head=fourth, bases={"e" * 40: ["tool/a.py"]})
        self.assertNotIn("that no part held", self.unmet())
        self.assertIn("1 file(s) changed after they were read", self.unmet())

    def test_a_failed_call_over_the_entry_points_is_made_again(self):
        self.part("app", "tool")
        fourth = self.write("fourth", **{"tool/a.py": "a = 2\n"})
        for run, status_, says in (("bad", "ERROR", "the call over the entry points of bad is ERROR: `own review --resume bad`"),
                                   ("good", "OK", "")):
            self.calls(("OK", ["tool/a.py"]), (status_, [], {"entry_points": True}), head=fourth, run=run,
                       bases={self.third: ["tool/a.py"]})
            self.assertIn(says, self.unmet())
            self.assertNotIn("--unread", self.unmet())
        self.assertEqual(self.unmet(), "")

    def test_a_name_with_control_characters_is_escaped(self):
        self.part("app", "tool")
        self.write("odd", **{"odd\x1b[2J.py": "x = 1\n"})
        self.assertIn("odd", self.unmet())
        self.assertNotIn("\x1b", self.unmet())


class Stamp(Base):
    def test_refused_unless_the_gate_passes(self):
        with self.assertRaisesRegex(stamp.StampError, "the gate is not met"):
            stamp.make(self.st, self.prof, "HEAD")
        self.assertFalse(stamp.key_path(self.st).exists())

    def test_triaged_project_is_stamped_with_counts_only(self):
        self.ready()
        text = stamp.make(self.st, self.prof, "HEAD", today="2026-10-22")
        lines = text.splitlines()
        self.assertEqual([line.split(" = ")[0] for line in lines], list(stamp.KEYS))
        self.assertIn(f'commit = "{self.head}"', lines)
        self.assertIn(f'review = "2 commits, 1 files shown, 0 not shown, {MODEL}"', lines)
        self.assertIn("fixed = 1", lines)
        self.assertIn("accepted = 1", lines)
        self.assertIn("open = 0", lines)
        self.assertNotIn(SECRET_TEXT, text)
        self.assertNotIn("synthetic: hardening", text)
        for path in (stamp.key_path(self.st), stamp.stored(self.st, "demo", self.head)):
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600, path)
        self.assertEqual(os.stat(self.st.root / "stamps").st_mode & 0o777, 0o700)
        self.assertEqual(status.status(self.st)["projects"][0]["stamp"], {"commit": self.head, "date": "2026-10-22"})

    def test_a_row_that_waits_is_named(self):   # D-301
        self.ready()
        rows = {r["severity"]: r["id"] for r in self.st.findings("demo")}
        text = stamp.make(self.st, self.prof, "HEAD", waits=[(rows["LOW"][:8], "a name is cut too late")])
        self.assertEqual(text.splitlines()[-2], "# waits: LOW app/server.py: a name is cut too late")
        self.assertEqual(tuple(tomllib.loads(text)), stamp.KEYS)
        self.assertNotIn(SECRET_TEXT, text)
        self.assertNotIn("synthetic: hardening", text)
        (self.repo / stamp.FILE).write_text(text)
        commit(self.repo, "auditer stamp")
        self.assertEqual(stamp.verify(self.st, self.repo), [])
        (self.repo / stamp.FILE).write_text(text.replace("too late", "in time"))
        commit(self.repo, "another text")
        self.assertEqual(stamp.verify(self.st, self.repo), ["the mac does not hold: the stamp was changed or made with another key"])

    def test_only_an_accepted_low_row_waits_and_its_text_is_one_plain_line(self):   # D-301
        self.ready()
        rows = {r["severity"]: r["id"] for r in self.st.findings("demo")}
        medium = self.finding("MEDIUM")
        self.st.set_status("demo", medium, "accepted", "synthetic: memory only")
        for row, text, why in ((rows["HIGH"], "x", "no accepted LOW"), (medium, "x", "no accepted LOW"), ("0" * 16, "x", "no accepted LOW"),
                               ("", "x", "no accepted LOW"), (rows["LOW"], "", "one line"), (rows["LOW"], "a\nmac = 1", "one line"),
                               (rows["LOW"], "caf\u00e9", "one line"), (rows["LOW"], "x" * 301, "one line")):
            with self.subTest(text=text[:9], why=why), self.assertRaisesRegex(stamp.StampError, why):
                stamp.make(self.st, self.prof, "HEAD", waits=[(row, text)])
        self.assertFalse(stamp.stored(self.st, "demo", self.head).exists())

    def test_repo_with_no_code_stamped_with_zero_counts(self):
        self.sweep()
        self.reviewed(files=0)
        self.assertIn('review = "2 commits, 0 files shown, 0 not shown', stamp.make(self.st, self.prof, "HEAD"))


class Verify(Base):
    def setUp(self):
        super().setUp()
        self.ready()
        self.text = stamp.make(self.st, self.prof, "HEAD")

    def commit_stamp(self, text=None):
        (self.repo / stamp.FILE).write_text(text or self.text)
        return commit(self.repo, "auditer stamp")

    def test_committed_stamp_holds(self):
        self.assertEqual(stamp.verify(self.st, self.repo), ["no .auditer-stamp at HEAD"])
        self.commit_stamp()
        self.assertEqual(stamp.verify(self.st, self.repo), [])
        (self.repo / ".release-check").write_text("read-through\tabc\t2026-10-22\n")
        commit(self.repo, "read-through")
        self.assertEqual(stamp.verify(self.st, self.repo), [])

    def test_forged_mac_fails(self):
        self.commit_stamp(self.text.replace("accepted = 1", "accepted = 0"))
        self.assertEqual(stamp.verify(self.st, self.repo),
                         ["the mac does not hold: the stamp was changed or made with another key"])

    def test_stamp_missing_from_store_fails(self):
        self.commit_stamp()
        stamp.stored(self.st, "demo", self.head).unlink()
        self.assertEqual(stamp.verify(self.st, self.repo), ["the store holds no such stamp"])

    def test_later_change_to_another_file_fails(self):
        self.commit_stamp()
        (self.repo / "app" / "server.py").write_text("def handle(request):\n    return 'changed'\n")
        later = commit(self.repo, "a change after the stamp")
        self.assertEqual(stamp.verify(self.st, self.repo),
                         [(f"commit {later[:12]} after the stamped one changes more than .auditer-stamp and "
                           ".release-check")])

    def test_a_moved_submodule_that_the_project_hides_fails(self):
        self.commit_stamp()
        before = stamp.verify(self.st, self.repo)
        (self.repo / ".gitmodules").write_text("[submodule \"s\"]\n\tpath = s\n\tignore = all\n")     # in the work tree only
        git(self.repo, "update-index", "--add", "--cacheinfo", f"160000,{self.head},s")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "only the submodule")
        later = git(self.repo, "rev-parse", "HEAD")
        plain = git(self.repo, "diff-tree", "-r", "--no-commit-id", "--name-only", later)
        self.assertEqual((before, plain), ([], ""))               # without the option git says nothing of it
        self.assertEqual(stamp.verify(self.st, self.repo),
                         [f"commit {later[:12]} after the stamped one changes more than .auditer-stamp and .release-check"])

    def test_a_commit_that_git_cannot_read_fails(self):
        self.commit_stamp()
        (self.repo / "app" / "server.py").write_text("def handle(request):\n    return 'changed'\n")
        later = commit(self.repo, "a change after the stamp")
        (self.repo / "app" / "server.py").write_text("def handle(request):\n    return 'ok!'\n")
        back = commit(self.repo, "and back")
        tree = git(self.repo, "rev-parse", f"{later}^{{tree}}")
        (self.repo / ".git" / "objects" / tree[:2] / tree[2:]).rename(self.tmp / "gone")
        self.assertEqual(stamp.verify(self.st, self.repo),
                         [f"git cannot say what commit {c[:12]} after the stamped one changes" for c in (back, later)])
        (self.repo / ".git" / "objects" / later[:2] / later[2:]).rename(self.tmp / "gone-too")
        self.assertNotEqual(stamp.verify(self.st, self.repo), [])

    def test_cli_exit_codes(self):
        def main(*argv):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return cli.main(["own", *argv, "--store", str(self.st.root)])
        self.assertEqual(main("stamp", "verify", "--repo", str(self.repo)), 1)
        self.commit_stamp()
        self.assertEqual(main("stamp", "verify", "--repo", str(self.repo)), 0)
        self.assertEqual(main("stamp", "verify", "--repo", str(self.tmp)), 2)       # not a repo
        self.assertEqual(main("stamp", "verify"), 2)                                 # no --repo
        self.assertEqual(main("gate", "--profile", "demo", "--pin", self.head), 0)
        low = next(r["id"] for r in self.st.findings("demo") if r["severity"] == "LOW")
        self.assertEqual(main("stamp", "--profile", "demo", "--pin", self.head, "--waits", low, "x y"), 0)
        self.assertIn("# waits: LOW app/server.py: x y\n", stamp.stored(self.st, "demo", self.head).read_text())
        self.assertEqual(main("stamp", "--profile", "demo", "--pin", self.head, "--waits", "nothing", "x y"), 1)
        self.assertEqual(main("gate", "--profile", "demo"), 1)    # HEAD is now the stamp commit, never reviewed


if __name__ == "__main__":
    unittest.main()
