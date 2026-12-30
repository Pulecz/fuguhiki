"""End-to-end test for the CLI (T-014): build a synthetic git repo, point `fuguhiki audit` at a stub `claude`, and
check it writes a draft report whose telemetry commit is FLAGGED by the deterministic prefilter. No real model call;
no network. (DESIGN 8, D-055.)"""
import contextlib
import fcntl
import io
import json
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from fuguhiki import cli, invoke

invoke.guard = lambda claude: ""   # the stubs here are no real CLI; test_invoke tests the guard (D-246)

ENV = {"HOME": os.environ["HOME"], "PATH": os.environ["PATH"], "LANG": "C.UTF-8",
       "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_AUTHOR_NAME": "A", "GIT_AUTHOR_EMAIL": "a@example.net",
       "GIT_COMMITTER_NAME": "A", "GIT_COMMITTER_EMAIL": "a@example.net"}

STUB = """\
#!/usr/bin/env python
import json, sys
argv = sys.argv[1:]
model = argv[argv.index("--model") + 1]
sys.stdin.read()
print(json.dumps([
    {"type": "system", "subtype": "init", "model": model},
    {"type": "result", "subtype": "success", "is_error": False, "safety_stops": 0,
     "modelUsage": {model: {"inputTokens": 1}}, "total_cost_usd": 0.01,
     "structured_output": {"verdict": "CLEAN", "summary": "", "findings": [], "unexamined": []}},
]))
"""


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], env=ENV, capture_output=True, check=True)


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fuguhiki-cli-")
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)
        self.enterContext(mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(pathlib.Path(self.tmp, "state"))}))   # the lock (T-243)
        self.repo = pathlib.Path(self.tmp, "repo")
        self.repo.mkdir()
        git(self.repo, "init", "-q", "-b", "main")
        (self.repo / "a.txt").write_text("base\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "base")
        self.base = subprocess.run(["git", "-C", str(self.repo), "rev-parse", "HEAD"],
                                   env=ENV, capture_output=True, text=True, check=True).stdout.strip()
        # one clean commit, one that adds a telemetry line the prefilter flags deterministically
        (self.repo / "a.txt").write_text("base\nmore\n")
        git(self.repo, "commit", "-qam", "clean change")
        (self.repo / "net.rs").write_text('let k = std::env::var("OPENAI_API_KEY");\n')
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "add key read")
        self.out = pathlib.Path(self.tmp, "out")
        stub = pathlib.Path(self.tmp, "claude")
        stub.write_text(STUB)
        stub.chmod(stub.stat().st_mode | stat.S_IEXEC | stat.S_IRWXU)
        self.claude = str(stub)

    def test_audit_writes_a_report_with_a_flagged_unit(self):
        rc = cli.main(["audit", "--repo", str(self.repo), "--range", f"{self.base}..HEAD",
                       "--pack", "nai", "--model", "claude-haiku-5-5", "--out", str(self.out),
                       "--claude", self.claude, "--timeout", "60"])
        self.assertEqual(rc, 0)
        report_md = (self.out / "report-repo.md").read_text()
        self.assertIn("**First pass:** fuguhiki", report_md)
        self.assertIn("add key read", report_md)              # the telemetry commit is detailed
        self.assertIn("1 clean, 1 flagged", report_md)       # clean counted, telemetry flagged
        self.assertTrue((self.out / "results.jsonl").exists())
        verdicts = [json.loads(line) for line in (self.out / "verdicts-repo.jsonl").read_text().splitlines()]
        flagged = [v for v in verdicts if v["verdict"] == "FLAGGED"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0]["flags"][0]["category"], "TELEMETRY")

    def test_an_audit_waits_for_no_other_run_and_makes_no_call_beside_it(self):
        """T-243, D-293. The other run holds the lock by an open of its own, as another process does."""
        lock = pathlib.Path(self.tmp, "state", "fuguhiki", "own", "claude.lock")
        lock.parent.mkdir(parents=True)
        err = io.StringIO()
        with open(lock, "w") as other, contextlib.redirect_stderr(err):
            other.write("a read of blog (process 1, since today)\n")
            other.flush()
            fcntl.flock(other, fcntl.LOCK_EX)
            rc = cli.main(["audit", "--repo", str(self.repo), "--range", f"{self.base}..HEAD", "--pack", "nai",
                           "--model", "claude-haiku-5-5", "--out", str(self.out), "--claude", self.claude])
        self.assertEqual((rc, (self.out / "results.jsonl").exists()), (2, False))
        self.assertIn("no call made: a read of blog (process 1, since today) is making calls now", err.getvalue())

    def test_out_inside_repo_refused(self):
        # T-025 F7 / D-026: never write into the audited checkout
        inside = self.repo / "fuguhiki-out"
        rc = cli.main(["audit", "--repo", str(self.repo), "--range", f"{self.base}..HEAD",
                       "--model", "claude-haiku-5-5", "--out", str(inside), "--claude", self.claude])
        self.assertEqual(rc, 2)
        self.assertFalse(inside.exists())

    def test_alias_model_refused(self):
        rc = cli.main(["audit", "--repo", str(self.repo), "--range", f"{self.base}..HEAD",
                       "--model", "opus", "--out", str(self.out), "--claude", self.claude])
        self.assertEqual(rc, 2)             # full id required (invoke.is_full_model_id)
        self.assertFalse((self.out / "results.jsonl").exists())

    def test_bad_billing_stops_before_any_call(self):
        # D-143: an `api` billing.toml without a usable key file stops the command; nothing is reviewed
        config = pathlib.Path(self.tmp, "config", "fuguhiki")
        config.mkdir(parents=True)
        (config / "billing.toml").write_text('billing = "api"\n')
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(config.parent)}):
            rc = cli.main(["audit", "--repo", str(self.repo), "--range", f"{self.base}..HEAD",
                           "--model", "claude-haiku-5-5", "--out", str(self.out), "--claude", self.claude])
        self.assertEqual(rc, 2)
        self.assertFalse((self.out / "results.jsonl").exists())


class Encoding(unittest.TestCase):
    def test_only_utf_8(self):   # D-247
        for name, code in (("ISO-8859-2", 2), ("ANSI_X3.4-1968", 2), ("utf8", None), ("UTF-8", None)):
            with self.subTest(name=name), mock.patch.object(cli.locale, "getpreferredencoding", return_value=name), \
                    contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
                if code:
                    self.assertEqual(cli.main(["own", "no-such-command"]), code)
                    self.assertIn(f"the locale's encoding is {name}, not UTF-8", err.getvalue())
                else:
                    self.assertRaises(SystemExit, cli.main, ["own", "no-such-command"])   # argparse got its turn


if __name__ == "__main__":
    unittest.main()
