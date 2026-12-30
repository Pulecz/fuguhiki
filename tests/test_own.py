"""Tests for the own-projects ground layer (T-028; DESIGN 11, D-059, D-065, D-066, D-080): strict profiles, a store
that refuses to live inside a git repo and writes 0700/0600, findings recorded once by id, an accepted finding that
needs a reason, and the `--json` status contract with counts only. Synthetic data; no scanner runs."""
import contextlib
import io
import json
import pathlib
import re
import stat
import subprocess
import tempfile
import threading
import unittest

from fuguhiki import cli
from fuguhiki.own import letter, profile, status, store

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

    def record(self, st, line, severity="LOW", category="LOGIC", file="src/a.py", explanation="why\nit matters"):
        return st.record("demo", {
            "check": "review", "tool": "claude -p", "tool_version": "m", "severity": severity, "file": file,
            "lines": [line, "a second line"],
            "detail": {"category": category, "attacker": "web page", "explanation": explanation}})["id"]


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

    def test_one_answer_for_several_or_for_none(self):
        st, first, second = self.two_findings()
        with self.assertRaisesRegex(store.StoreError, "no finding 00000000 for demo"):
            st.set_verdicts("demo", [first, "0" * 8], "real", "fixed", "a" * 40)
        self.assertFalse(any("verdict" in row for row in st.findings("demo")))
        rows = st.set_verdicts("demo", [first[:8], second, first], "real", fixed_in="a" * 40)
        self.assertEqual([row["id"] for row in rows], [first, second])
        for row in st.findings("demo"):
            self.assertEqual((row["status"], row["verdict_reason"], row["fixed_in"]), ("open", "fixed in " + "a" * 12, "a" * 40))

    def test_the_first_digits_name_one_finding_or_none(self):
        st, first, _ = self.two_findings()
        with self.assertRaisesRegex(store.StoreError, "no finding"):
            st.set_verdict("demo", first[:7], "real")
        rows = st.findings("demo")
        rows[1]["id"] = first[:8] + "0" * 8 if first[8:] != "0" * 8 else first[:8] + "1" * 8
        st._save("demo", rows)
        with self.assertRaisesRegex(store.StoreError, "fits 2 findings"):
            st.set_verdict("demo", first[:8], "real")
        self.assertEqual(st.set_verdict("demo", first, "real")["id"], first)

    def test_a_commit_goes_with_real_only_and_the_next_answer_takes_it_back(self):
        st, fid, _ = self.two_findings()
        with self.assertRaisesRegex(store.StoreError, "repairs what is real"):
            st.set_verdict("demo", fid, "not-a-bug", "a constant", "a" * 40)
        st.set_verdict("demo", fid, "real", fixed_in="a" * 40)
        self.assertNotIn("fixed_in", st.set_verdict("demo", fid, "real", "the repair does not hold"))

    def test_a_repair_opens_an_accepted_one_again_and_keeps_its_reason_as_a_note(self):
        st, first, second = self.two_findings()
        st.set_verdict("demo", first, "accepted-risk", "waits for the next version")
        st.set_status("demo", second, "fixed", "not reported again")
        for row in st.set_verdicts("demo", [first, second], "real", fixed_in="a" * 40):
            self.assertEqual((row["status"], row["reason"], len(row.get("notes", []))),
                             ("open", "", 1) if row["id"] == first else ("fixed", "not reported again", 0))
        note = st.findings("demo")[0]["notes"][0]
        self.assertEqual((note["call"], note["verdict"], note["reason"]),
                         ("mark", "accepted", "accepted-risk: waits for the next version"))

    def test_real_without_a_repair_leaves_an_accepted_one_accepted(self):
        """The owner may accept what the project calls real: the reason they wrote stands."""
        st, fid, _ = self.two_findings()
        st.set_status("demo", fid, "accepted", "local only, says the owner")
        row = st.set_verdict("demo", fid, "real")
        self.assertEqual((row["status"], row["reason"], "notes" in row), ("accepted", "local only, says the owner", False))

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

    def test_cli_marks_a_repair_that_its_repo_has(self):
        st, first, second = self.two_findings()
        git = ["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@example.org"]
        subprocess.run([*git[:3], "init", "-q"], check=True)
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "a repair"], check=True)
        head = subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            mark = ["own", "mark", "--profile", "demo", "--store", str(self.root), "--as", "real", "--id", first[:8], second]
            self.assertEqual(cli.main([*mark, "--fixed-in", "f" * 40]), 2)
            self.assertFalse(any("verdict" in row for row in st.findings("demo")))
            self.assertEqual(cli.main([*mark, "--fixed-in", head[:9]]), 0)
            cli.main(["own", "show", "--profile", "demo", "--store", str(self.root)])
        self.assertEqual({row["fixed_in"] for row in st.findings("demo")}, {head})
        self.assertIn("2 of them are repaired, says the project, and stay open until the repair is read", out.getvalue())


class Show(Base):
    """`own show` (T-186, D-260): the open findings of one project, for whoever fixes them."""

    def show(self, *extra, name="demo"):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["own", "show", "--profile", name, "--store", str(self.root), *extra])
        return code, out.getvalue(), err.getvalue()

    def test_every_open_finding_once_by_kind_and_file_the_worst_kind_first(self):
        st = self.store_with_profile()
        logic = [self.record(st, f"n = {i}", file=f) for i, f in enumerate(("src/b.py", "src/a.py", "src/b.py"))]
        secret = st.record("demo", FINDING)["id"]
        web = self.record(st, "x = 1", severity="MEDIUM", category="WEB")
        fixed, accepted = self.record(st, "old = 1"), self.record(st, "old = 2")
        st.set_status("demo", fixed, "fixed", "read")
        st.set_verdict("demo", accepted, "accepted-risk", "one user")
        st.set_verdict("demo", logic[0], "real", "fixed in abc1234")
        for extra in ((), ("--full",)):
            code, out, _ = self.show(*extra)
            self.assertEqual(code, 0)
            self.assertEqual({i: out.count(i) for i in (*logic, secret, web)}, dict.fromkeys((*logic, secret, web), 1))
            self.assertFalse(fixed in out or accepted in out)
            self.assertIn("demo: 5 open (HIGH 1, MEDIUM 1, LOW 3) in 3 kind(s)", out)
            heads = [line for line in out.splitlines() if line and not line.startswith(" ")]
            self.assertEqual(heads[1:], ["secrets: 1", "WEB: 1", "LOGIC: 3"])
            self.assertEqual(out.count("  src/b.py\n"), 1)
            self.assertIn("answered real: fixed in abc1234", out)

    def test_the_explanation_only_with_full(self):
        st = self.store_with_profile()
        self.record(st, "y" * 150)
        _, out, _ = self.show()
        self.assertIn("y" * 97 + "...\n", out)
        self.assertFalse("matters" in out or "a second line" in out)
        _, out, _ = self.show("--full")
        for text in ("y" * 150, "a second line", "attacker: web page", "      why\n      it matters\n"):
            self.assertIn(text, out)

    def test_a_control_character_in_a_finding_is_written_out(self):
        st = self.store_with_profile()
        self.record(st, "a\x1b[2Jb", file="src/\x1b]0;t\x07.py", explanation="one\x1b[31m\u202etwo\rthree")
        for extra in ((), ("--full",)):
            _, out, _ = self.show(*extra)
            self.assertFalse(set(out) & set("\x1b\x07\r\u202e"), extra)
            self.assertIn("a\\x1b[2Jb", out)

    def test_nothing_open_and_an_unknown_project(self):
        self.store_with_profile()
        self.assertEqual(self.show(), (0, "demo: 0 open\n", ""))
        code, _, err = self.show(name="nope")
        self.assertEqual(code, 2)
        self.assertIn("no profile", err)


class Letter(Base):
    """`own letter` (T-184, D-265): what a project is sent is the list in the store, whole."""

    def letter(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["own", "letter", "--profile", "demo", "--store", str(self.root), *extra])
        return code, out.getvalue(), err.getvalue()

    def filled(self):
        """A store with three open findings and two closed ones, and the frame of its letter."""
        st = self.store_with_profile()
        self.open = [self.record(st, "n = 1", explanation="SECRET WORDS"), st.record("demo", FINDING)["id"],
                     self.record(st, "x = 1", severity="MEDIUM", category="WEB", file="src/we|rd\n`b\u202e.py")]
        self.closed = [self.record(st, "old = 1"), self.record(st, "old = 2")]
        st.set_status("demo", self.closed[0], "fixed", "read")
        st.set_verdict("demo", self.closed[1], "accepted-risk", "one user")
        st.set_verdict("demo", self.open[0], "real", "read")
        path = self.tmp / "letter.md"
        self.assertEqual(self.letter("--to", str(path))[0], 0)
        return st, path

    def test_the_frame_lists_every_open_finding_and_no_other(self):
        st, path = self.filled()
        text = path.read_text()
        rows = [line for line in text.splitlines() if re.match(r"\| [0-9a-f]{8}", line)]
        self.assertEqual([row[2:10] for row in rows], [self.open[i][:8] for i in (1, 2, 0)])   # the worst first
        self.assertEqual([row.count(" | ") for row in rows], [5, 5, 5])   # a name in the code ends no cell and no line
        self.assertTrue(text.isascii())
        self.assertEqual([row.split(" | ")[4] for row in rows], ["scanner (gitleaks)", "read by the reviewer only", "read"])
        self.assertEqual([row.split(" | ")[5] for row in rows], ["none |", "none |", "real |"])
        for said in ("SECRET WORDS", "n = 1", "synthetic-not-a-secret", "web page", *(i[:8] for i in self.closed)):
            self.assertNotIn(said, text)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_the_file_says_who_sends_it_and_nothing_else_does(self):
        """The sender's folder is on the sender's machine: a frame that names one is wrong for everybody else (D-271)."""
        self.filled()
        text = (self.tmp / "letter.md").read_text()
        self.assertIn("# Handoff from fuguhiki (", text)
        self.assertIn("commit the result, then remove this file.", text)
        path = self.tmp / "my_tools_handoff.md"
        self.assertEqual(self.letter("--to", str(path))[0], 0)
        text = path.read_text()
        for said in ("# Handoff from my_tools (", "`make handoff-done FILE=my_tools_handoff.md SHA=<that sha256>`",
                     "--full` in my_tools's folder", "`demo_handoff.md` in my_tools's root"):
            self.assertIn(said, text)
        self.assertNotIn(str(self.tmp), text)
        for said in ("auditer", "../"):
            self.assertNotIn(said, letter.HEAD + letter.TAIL)

    def test_a_letter_that_lies_there_is_never_written_over(self):
        _, path = self.filled()
        path.write_text("not applied yet")
        link = self.tmp / "link.md"
        link.symlink_to(self.tmp / "elsewhere.md")
        for there in (path, link):
            code, _, err = self.letter("--to", str(there))
            self.assertEqual(code, 2)
            self.assertIn("exists", err)
        self.assertEqual(path.read_text(), "not applied yet")
        self.assertFalse((self.tmp / "elsewhere.md").exists())

    def test_the_check_names_what_is_missing_closed_or_empty(self):
        st, path = self.filled()
        code, out, _ = self.letter("--check", str(path))
        self.assertEqual(code, 1)
        self.assertRegex(out, r"[1-9]\d* marked place\(s\) not filled in")
        done = re.sub(r"\(TO FILL IN: [^)]*\)", "commit 0123456789abcdef0123, sha256 deadbeef...", path.read_text())
        path.write_text(done)
        self.assertEqual(self.letter("--check", str(path))[:2], (0, f"{path}: 3 of 3 open finding(s) of demo named\n"))
        path.write_text(done.replace(self.open[2][:8], "x"))
        code, out, _ = self.letter("--check", str(path))
        self.assertEqual(code, 1)
        self.assertIn(f"open and not in the letter: {self.open[2][:8]}\n", out)
        self.assertIn("2 of 3", out)
        path.write_text(done)
        st.set_status("demo", self.open[1], "fixed", "read")
        code, out, _ = self.letter("--check", str(path))
        self.assertEqual(code, 0)   # a letter may say of a finding that it is closed
        self.assertIn(f"note: in the letter and not open: {self.open[1][:8]}\n", out)
        self.assertIn("2 of 2", out)

    def test_nothing_open_and_no_file(self):
        self.store_with_profile()
        path = self.tmp / "letter.md"
        self.assertEqual(self.letter("--to", str(path))[0], 2)
        self.assertFalse(path.exists())
        self.assertEqual(self.letter("--check", str(path))[0], 2)

    def test_ids_that_begin_alike_are_written_longer(self):
        rows = [dict(id="abcdef01" + tail, status="open") for tail in ("2345", "2355", "9999")]
        self.assertEqual(set(letter.short_ids(rows).values()), {"abcdef01234", "abcdef01235", "abcdef01999"})
        for row in rows:
            row.update(severity="LOW", file="a.py")
        # eight digits that fit three findings name none of them
        self.assertEqual(letter.check("abcdef01 abcdef01234", rows), (["abcdef01235", "abcdef01999"], [], 0))


if __name__ == "__main__":
    unittest.main()
