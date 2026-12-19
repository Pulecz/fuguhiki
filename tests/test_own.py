"""Tests for the own-projects ground layer (T-028; DESIGN 11, D-059, D-065, D-066, D-080): strict profiles, a store
that refuses to live inside a git repo and writes 0700/0600, findings recorded once by id, an accepted finding that
needs a reason, and the `--json` status contract with counts only. Synthetic data; no scanner runs."""
import contextlib
import io
import json
import pathlib
import stat
import subprocess
import tempfile
import threading
import unittest

from fuguhiki import cli
from fuguhiki.own import profile, status, store

PROFILE = """\
name = "demo"
repo = "{repo}"
exposure = "network"
entry_points = ["src/server.py"]
"""

FINDING = {"check": "secrets", "tool": "gitleaks", "tool_version": "8.30.1", "severity": "HIGH",
           "file": "src/config.py", "lines": ['TOKEN = "synthetic-not-a-secret"']}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-own-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)
        self.repo = self.tmp / "demo"
        self.repo.mkdir()
        self.root = self.tmp / "store"

    def store_with_profile(self, text=None):
        st = store.Store(self.root)
        (self.root / "profiles" / "demo.toml").write_text(text or PROFILE.format(repo=self.repo))
        return st


class Profiles(Base):
    def test_loads(self):
        p = self.store_with_profile().profiles()[0]
        self.assertEqual((p.name, p.exposure, p.entry_points), ("demo", "network", ["src/server.py"]))

    def test_unknown_key_fails(self):
        st = self.store_with_profile(PROFILE.format(repo=self.repo) + 'colour = "red"\n')
        with self.assertRaisesRegex(profile.ProfileError, "unknown key"):
            st.profiles()

    def test_bad_exposure_fails(self):
        st = self.store_with_profile(PROFILE.format(repo=self.repo).replace('"network"', '"internet"'))
        with self.assertRaisesRegex(profile.ProfileError, "exposure"):
            st.profiles()

    def test_pack_is_a_name(self):
        st = self.store_with_profile(PROFILE.format(repo=self.repo) + 'pack = "installer"\n')
        self.assertEqual(st.profiles()[0].pack, "installer")
        st = self.store_with_profile(PROFILE.format(repo=self.repo) + 'pack = "../own"\n')
        with self.assertRaisesRegex(profile.ProfileError, "pack"):
            st.profiles()

    def test_sinks_are_strict_tables(self):
        """D-209: a sink is a table of a one-line `text` and an optional `under` inside the repository."""
        good = PROFILE.format(repo=self.repo) + 'sinks = [{text = "Raw(", under = "src/pages/"}, {text = "eval("}]\n'
        self.assertEqual(self.store_with_profile(good).profiles()[0].sinks,
                         [{"text": "Raw(", "under": "src/pages"}, {"text": "eval(", "under": ""}])
        for sinks, why in (('[{text = "Raw(", colour = "red"}]', "unknown key.s. in a sink: colour"),
                           ('[{under = "src"}]', "text must be a non-empty string"),
                           ('[{text = "a\\nb"}]', "text must be a non-empty string of one line"),
                           ('[{text = "Raw(", under = "../other"}]', "inside the repository"),
                           ('[{text = "Raw(", under = "/etc"}]', "inside the repository"),
                           ('[{text = "Raw(", under = 3}]', "under must be str"),
                           ('["Raw("]', "each sink must be a table")):
            st = self.store_with_profile(PROFILE.format(repo=self.repo) + f"sinks = {sinks}\n")
            with self.subTest(sinks=sinks), self.assertRaisesRegex(profile.ProfileError, why):
                st.profiles()

    def test_name_must_match_file(self):
        st = self.store_with_profile(PROFILE.format(repo=self.repo).replace('"demo"', '"other"'))
        with self.assertRaisesRegex(profile.ProfileError, "file name"):
            st.profiles()


class StoreRules(Base):
    def test_refuses_a_root_inside_a_git_repo(self):
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        with self.assertRaisesRegex(store.StoreError, "inside a git repository"):
            store.Store(self.repo / "findings-here")

    def test_modes_are_private(self):
        st = self.store_with_profile()
        st.record("demo", FINDING)
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)
        path = self.root / "findings" / "demo.jsonl"
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_same_finding_recorded_once(self):
        st = self.store_with_profile()
        a = st.record("demo", FINDING)
        b = st.record("demo", dict(FINDING))
        self.assertEqual(a["id"], b["id"])
        self.assertEqual(len(st.findings("demo")), 1)

    def test_seen_again_takes_the_new_severity_keeps_status(self):
        st = self.store_with_profile()
        fid = st.record("demo", FINDING)["id"]
        st.set_status("demo", fid, "accepted", "synthetic reason")
        row = st.record("demo", dict(FINDING, severity="LOW", tool_version="8.31.0"))
        self.assertEqual((row["severity"], row["tool_version"], row["status"]), ("LOW", "8.31.0", "accepted"))
        self.assertEqual(st.findings("demo")[0]["severity"], "LOW")

    def test_a_finding_quotes_its_lines(self):
        st = self.store_with_profile()
        with self.assertRaisesRegex(store.StoreError, "quotes its lines"):
            st.record("demo", dict(FINDING, lines=[]))

    def test_concurrent_cache_saves_never_leave_a_broken_file(self):
        # Every repo's commit saves the fast pass's cache; two at once must leave one whole file (D-127).
        big, small = {f"crates.io:first:n{i}": "2020-01-01" for i in range(3000)}, {"pypi:first:one": "2021-01-01"}
        store.Store(self.root).save_fast_cache(small)
        errors = []

        def loop(work, times):
            for _ in range(times):
                try:
                    work()
                except Exception as exc:   # any exception a writer or the reader hits fails the test
                    errors.append(repr(exc))

        jobs = [lambda c=c: store.Store(self.root).save_fast_cache(c) for c in (big, small)]
        threads = [threading.Thread(target=loop, args=(j, 200)) for j in jobs]
        threads.append(threading.Thread(target=loop, args=(lambda: store.Store(self.root).fast_cache(), 400)))
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertIn(store.Store(self.root).fast_cache(), (big, small))
        self.assertEqual([p.name for p in self.root.iterdir() if p.name.startswith("fast_cache")], ["fast_cache.json"])

    def test_accepting_needs_a_reason(self):
        st = self.store_with_profile()
        fid = st.record("demo", FINDING)["id"]
        with self.assertRaisesRegex(store.StoreError, "reason"):
            st.set_status("demo", fid, "accepted", "  ")
        self.assertEqual(st.set_status("demo", fid, "accepted", "test fixture, never shipped")["status"], "accepted")


class Status(Base):
    def test_counts_and_gate(self):
        st = self.store_with_profile()
        st.record("demo", FINDING)
        low = st.record("demo", dict(FINDING, severity="LOW", lines=["x = 1"]))
        st.set_status("demo", low["id"], "fixed")
        data = status.status(st)
        p = data["projects"][0]
        self.assertEqual(data["contract"], status.CONTRACT)
        self.assertEqual(p["open"], {"LOW": 0, "MEDIUM": 0, "HIGH": 1, "CRITICAL": 0})
        self.assertEqual((p["fixed"], p["accepted"]), (1, 0))
        self.assertTrue(p["release_blocked"])          # an open HIGH blocks the release (D-059)

    def test_cli_json_carries_counts_only(self):
        st = self.store_with_profile()
        st.record("demo", FINDING)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["own", "status", "--json", "--store", str(self.root)])
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertEqual(json.loads(text)["projects"][0]["open"]["HIGH"], 1)
        self.assertNotIn("synthetic-not-a-secret", text)   # no finding text leaves the store (D-065)
        self.assertNotIn("src/config.py", text)

    def test_cli_refuses_store_in_repo(self):
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cli.main(["own", "status", "--store", str(self.repo / "s")])
        self.assertEqual(rc, 2)


class Answers(Base):
    """A project's answer to a finding it was sent (D-154): recorded beside the status, counted by `own status`."""

    def two_findings(self):
        st = self.store_with_profile()
        first = st.record("demo", FINDING)["id"]
        second = st.record("demo", dict(FINDING, severity="MEDIUM", lines=["y = 2"]))["id"]
        return st, first, second

    def test_real_keeps_the_status_open(self):
        st, fid, _ = self.two_findings()
        row = st.set_verdict("demo", fid, "real", "fixed in abc1234")
        self.assertEqual((row["verdict"], row["verdict_reason"], row["status"]), ("real", "fixed in abc1234", "open"))
        self.assertTrue(row["verdict_date"])

    def test_not_a_bug_accepts_with_the_answer_in_the_reason(self):
        st, fid, _ = self.two_findings()
        row = st.set_verdict("demo", fid, "not-a-bug", "the value is a test constant")
        self.assertEqual((row["status"], row["reason"]), ("accepted", "not-a-bug: the value is a test constant"))

    def test_refusals(self):
        st, fid, _ = self.two_findings()
        for verdict in ("not-a-bug", "accepted-risk"):
            with self.assertRaisesRegex(store.StoreError, "reason"):
                st.set_verdict("demo", fid, verdict, " ")
        with self.assertRaisesRegex(store.StoreError, "not one of"):
            st.set_verdict("demo", fid, "maybe")
        with self.assertRaisesRegex(store.StoreError, "no finding"):
            st.set_verdict("demo", "0" * 16, "real")

    def test_seen_again_keeps_the_answer(self):
        st, fid, _ = self.two_findings()
        st.set_verdict("demo", fid, "accepted-risk", "local only")
        row = st.record("demo", FINDING)
        self.assertEqual((row["verdict"], row["status"]), ("accepted-risk", "accepted"))

    def test_status_counts_the_answers(self):
        st, first, second = self.two_findings()
        st.set_verdict("demo", first, "real")
        st.set_verdict("demo", second, "not-a-bug", "dead code")
        data = status.status(st)
        self.assertEqual(data["contract"], 5)
        self.assertEqual(data["projects"][0]["answers"], {"real": 1, "not-a-bug": 1, "accepted-risk": 0})

    def test_cli_mark_then_status(self):
        st, fid, _ = self.two_findings()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["own", "mark", "--profile", "demo", "--id", fid, "--as", "real", "--store", str(self.root)])
            bad = cli.main(["own", "mark", "--profile", "demo", "--id", fid, "--as", "not-a-bug",
                            "--store", str(self.root)])
            cli.main(["own", "status", "--store", str(self.root)])
        self.assertEqual((rc, bad), (0, 2))
        text = out.getvalue()
        self.assertIn(f"demo {fid}: real; status open", text)
        self.assertIn("answers real 1", text)
        self.assertIn("answers from the projects (D-154): 1 real of 1", text)
        self.assertNotIn("synthetic-not-a-secret", text)   # no finding text leaves the store (D-065)
        self.assertNotIn("src/config.py", text)


if __name__ == "__main__":
    unittest.main()
