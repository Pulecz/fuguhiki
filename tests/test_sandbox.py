"""Tests for fuguhiki/sandbox.py and the sandboxed form of `invoke.run` (D-103, D-109): the bwrap command line keeps
the owner's home out but for the credentials file, mounts the copy read-only as the working directory and clears the
environment; `invoke.run` passes the tools, applies the wrap, writes the raw output 0600 before judging it, and
lists the tool calls. No real model call and no bwrap run here (the live test does both)."""
import json
import os
import pathlib
import shutil
import tempfile
import unittest

from fuguhiki import invoke, sandbox

invoke.guard = lambda claude: ""   # the stubs here are no real CLI; test_invoke tests the guard (D-246)

MODEL = "claude-sonnet-5-5"
SCHEMA = {"type": "object"}


def events(calls=(), verdict="CLEAN"):
    uses = [{"type": "assistant", "message": {"content": [
        {"type": "tool_use", "name": name, "input": {"file_path": path}} for name, path in calls]}}]
    result = {"type": "result", "subtype": "success", "is_error": False, "modelUsage": {MODEL: {}},
              "usage": {"input_tokens": 5, "output_tokens": 2}, "structured_output": {"verdict": verdict}}
    return json.dumps([{"type": "system", "subtype": "init"}, *uses, result])


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-sandbox-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)


class LintArgv(Base):
    def test_shape(self):
        line = sandbox.lint_argv(self.tmp, ["/usr/bin/eslint", "."])
        self.assertNotIn("--share-net", line)
        self.assertIn("--unshare-all", line)
        bound = line.index(str(self.tmp.resolve()))
        self.assertEqual(line[bound - 1:bound + 2], ["--ro-bind", str(self.tmp.resolve()), sandbox.TREE])
        self.assertEqual(line[line.index("--chdir") + 1], sandbox.TREE)
        self.assertNotIn("/opt/claude-code", line)
        self.assertNotIn(".credentials.json", " ".join(line))
        self.assertEqual(line[-3:], ["--", "/usr/bin/eslint", "."])

    def test_no_tree(self):
        with self.assertRaises(sandbox.SandboxError):
            sandbox.lint_argv(self.tmp / "nope", ["eslint"])


class ReviewerArgv(Base):
    def test_shape(self):
        tree = self.tmp / "tree"
        tree.mkdir()
        creds = self.tmp / "home" / ".claude" / ".credentials.json"
        creds.parent.mkdir(parents=True)
        creds.write_text("{}")
        line = sandbox.reviewer_argv(tree, ["claude", "-p"], sandbox.credentials_file(self.tmp / "home"))
        self.assertEqual(line[0], "/usr/bin/bwrap")
        self.assertEqual(line[-3:], ["--", "claude", "-p"])
        for flag in ("--unshare-all", "--share-net", "--clearenv", "--die-with-parent"):
            self.assertIn(flag, line)
        pairs = list(zip(line, line[1:], line[2:]))
        self.assertIn(("--ro-bind", str(tree.resolve()), sandbox.TREE), pairs)
        self.assertIn(("--tmpfs", "/home", "--ro-bind"), pairs)
        self.assertEqual(line[line.index("--chdir") + 1], sandbox.TREE)
        # Of the owner's home only the credentials file enters, and only after /home became an empty tmpfs.
        home = str(pathlib.Path.home())
        sources = [line[i + 1] for i, a in enumerate(line) if a in ("--bind", "--ro-bind")]
        self.assertEqual([s for s in sources if s.startswith((home, str(self.tmp / "home")))], [str(creds)])
        self.assertLess(line.index("/home"), line.index(str(creds)))
        env = {line[i + 1]: line[i + 2] for i, a in enumerate(line) if a == "--setenv"}
        self.assertEqual(env, {"PATH": "/usr/bin", "LANG": "C.UTF-8", "TMPDIR": "/tmp", "HOME": sandbox.HOME, invoke.NO_ATTACHMENTS: "1"})

    def test_api_key_file(self):
        """D-143: the key file read-only at /work/key, a shell exporting it, no subscription file, no key in argv."""
        tree = self.tmp / "tree"
        tree.mkdir()
        key = self.tmp / "key"
        key.write_text("sk-test-123\n")
        line = sandbox.reviewer_argv(tree, ["claude", "-p"], key_file=key)
        self.assertIn(("--ro-bind", str(key.resolve()), sandbox.KEY), list(zip(line, line[1:], line[2:])))
        self.assertEqual(line[line.index("--") + 1:], [*sandbox.KEY_WRAPPER, "claude", "-p"])
        self.assertNotIn(".credentials.json", " ".join(line))
        self.assertNotIn("sk-test", " ".join(line))
        env = {line[i + 1]: line[i + 2] for i, a in enumerate(line) if a == "--setenv"}
        self.assertNotIn("ANTHROPIC_API_KEY", env)

    def test_exactly_one_credential(self):
        tree = self.tmp / "tree"
        tree.mkdir()
        for kwargs in ({}, {"credentials": self.tmp / "c.json", "key_file": self.tmp / "key"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(sandbox.SandboxError):
                sandbox.reviewer_argv(tree, ["claude"], **kwargs)

    def test_billed(self):
        home = self.tmp / "home"
        (home / ".claude").mkdir(parents=True)
        (home / ".claude" / ".credentials.json").write_text("{}")
        self.assertEqual(sandbox.billed(invoke.Billing(), home),
                         {"credentials": home / ".claude" / ".credentials.json"})
        self.assertEqual(sandbox.billed(invoke.Billing(invoke.API, self.tmp / "key"), home),
                         {"key_file": self.tmp / "key"})

    def test_missing_credentials_or_copy(self):
        with self.assertRaises(sandbox.SandboxError):
            sandbox.credentials_file(self.tmp)
        with self.assertRaises(sandbox.SandboxError):
            sandbox.reviewer_argv(self.tmp / "absent", ["claude"], self.tmp / "c.json")


class ToolCalls(unittest.TestCase):
    def test_listed_in_order(self):
        out = invoke.parse(events([("Read", "/work/tree/a.py"), ("Grep", None)]), MODEL)
        self.assertEqual(out.status, invoke.OK)
        self.assertEqual(out.tool_calls, [["Read", "/work/tree/a.py"], ["Grep", None]])

    def test_odd_events_do_not_crash(self):
        text = json.dumps(["x", {"type": "assistant", "message": "y"}, json.loads(events())[-1]])
        self.assertEqual(invoke.parse(text, MODEL).status, invoke.OK)


STUB = """\
#!/usr/bin/env python
import json, sys
sys.stdin.read()
open({record!r}, "w").write(json.dumps(sys.argv))
sys.stdout.write({output!r})
"""


class SandboxedRun(Base):
    def test_tools_wrap_and_raw(self):
        record = self.tmp / "argv.json"
        stub = self.tmp / "claude"
        stub.write_text(STUB.format(record=str(record), output=events([("Read", "/work/tree/a.py")])))
        stub.chmod(0o755)
        raw = self.tmp / "raw.json"
        wrapped = []

        def wrap(command):
            wrapped.append(command)
            return ["/usr/bin/env", *command]

        out = invoke.run("P", MODEL, "SYS", SCHEMA, 30, claude=str(stub), tools="Read,Grep,Glob", wrap=wrap,
                         raw_path=raw)
        self.assertEqual(out.status, invoke.OK)
        self.assertEqual(len(wrapped), 1)
        argv = json.loads(record.read_text())
        self.assertEqual(argv[argv.index("--tools") + 1], "Read,Grep,Glob")
        self.assertEqual(json.loads(raw.read_text())[-1]["type"], "result")
        self.assertEqual(os.stat(raw).st_mode & 0o777, 0o600)
        self.assertEqual(out.tool_calls, [["Read", "/work/tree/a.py"]])


if __name__ == "__main__":
    unittest.main()
