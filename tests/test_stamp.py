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
import unittest

from fuguhiki import cli, gitrange
from fuguhiki.own import stamp, status, store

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
            f"2 of 2 commit(s) not reviewed on {MODEL} (D-150): run `own review --whole --pin --model {MODEL}`"])
        self.reviewed(run="f1")
        self.assertEqual(stamp.gate(self.st, self.prof, "HEAD")[1], [])
        self.reviewed(model=OTHER, run="s2", status_="INCONCLUSIVE", files=3)
        _, unmet, facts = stamp.gate(self.st, self.prof, "HEAD")
        self.assertEqual(unmet, [])
        self.assertEqual(facts["review"], f"2 commits, 1 files shown, 0 not shown, {MODEL}")
        self.reviewed(run="f2", status_="ERROR", commits=[self.head])
        self.assertEqual(stamp.gate(self.st, self.prof, "HEAD")[1], ["1 commit(s) whose latest review is not OK"])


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
        self.assertEqual(main("gate", "--profile", "demo"), 1)    # HEAD is now the stamp commit, never reviewed


if __name__ == "__main__":
    unittest.main()
