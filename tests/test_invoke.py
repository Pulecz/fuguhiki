"""Tests for fuguhiki/invoke.py: the argv, the scrubbed env, the output judging, and the subprocess run with a stub
`claude` (no real model call). DESIGN 7 (D-009, D-031, D-032, D-037)."""

import json
import os
import pathlib
import tempfile
import time
import unittest
from unittest import mock

from fuguhiki import invoke

MODEL = "claude-haiku-5-5"
SCHEMA = {"type": "object", "properties": {"verdict": {"type": "string"}}, "required": ["verdict"]}


def event_array(result, extra=()):
    """A minimal `claude -p --output-format json` array: an init event, any extras, then the result."""
    init = {"type": "system", "subtype": "init", "model": MODEL}
    return json.dumps([init, *extra, result])


def result_event(model=MODEL, structured=None, is_error=False, subtype="success", safety_stops=0):
    return {
        "type": "result", "subtype": subtype, "is_error": is_error,
        "modelUsage": {model: {"inputTokens": 1}}, "total_cost_usd": 0.01, "safety_stops": safety_stops,
        "usage": {"input_tokens": 2, "cache_creation_input_tokens": 1500, "cache_read_input_tokens": 300,
                  "output_tokens": 40, "service_tier": "standard"},
        "structured_output": {"verdict": "CLEAN"} if structured is None else structured,
    }


NOTICE = {"type": "system", "subtype": "informational",
          "content": "Model safeguards stopped the response above", "level": "notice"}


class Argv(unittest.TestCase):
    def test_shape_and_isolation(self):
        line = invoke.argv(MODEL, "SYS", SCHEMA, claude="claude")
        self.assertEqual(line[:5], ["claude", "-p", "--verbose", "--model", MODEL])  # verbose: the event array (S7)
        for flag in ("--safe-mode", "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence"):
            self.assertIn(flag, line)
        self.assertEqual(line[line.index("--setting-sources") + 1], "")  # sources off, not a value
        self.assertEqual(line[line.index("--tools") + 1], "")            # review pass: no tools
        self.assertEqual(line[line.index("--json-schema") + 1], json.dumps(SCHEMA))
        self.assertNotIn("--bare", line)      # D-030; the API path keeps these flags too (D-143)
        self.assertFalse([a for a in line if a.startswith("--add-dir")])   # review pass adds no path

    def test_add_dirs_one_value_each(self):
        line = invoke.argv(MODEL, "SYS", SCHEMA, tools="Read", add_dirs=("/work/prototype",))
        # the `=` form: --add-dir takes several values and would swallow a following bare argument
        self.assertEqual([a for a in line if a.startswith("--add-dir")], ["--add-dir=/work/prototype"])

    def test_alias_refused(self):
        with self.assertRaises(ValueError):
            invoke.argv("opus", "SYS", SCHEMA)


class ChildEnv(unittest.TestCase):
    def test_only_three_keys(self):
        source = {"HOME": "/home/user", "PATH": "/bin", "LANG": "en_US.UTF-8",
                  "CLAUDE_EFFORT": "xhigh", "CLAUDE_CODE_PLUGIN_DIRS": "/p", "FOO": "bar"}
        self.assertEqual(invoke.child_env(source), {"HOME": "/home/user", "PATH": "/bin", "LANG": "en_US.UTF-8"})

    def test_lang_default(self):
        self.assertEqual(invoke.child_env({"HOME": "/h", "PATH": "/b"})["LANG"], "C.UTF-8")

    def test_missing_home_fails(self):
        with self.assertRaises(RuntimeError):
            invoke.child_env({"PATH": "/b"})

    def test_api_key_added_only_on_the_api_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = pathlib.Path(tmp, "key")
            key.write_text("sk-test-123\n")
            source = {"HOME": "/h", "PATH": "/b"}
            self.assertEqual(invoke.child_env(source, invoke.Billing(invoke.API, key))["ANTHROPIC_API_KEY"],
                             "sk-test-123")
            self.assertNotIn("ANTHROPIC_API_KEY", invoke.child_env(source, invoke.Billing()))
            # a key in the parent's environment never passes through on its own
            self.assertNotIn("ANTHROPIC_API_KEY", invoke.child_env(dict(source, ANTHROPIC_API_KEY="sk-parent")))


class Billing(unittest.TestCase):
    """D-143: `billing.toml` picks the path; no file is the subscription; anything doubtful stops the run."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-test-"))
        self.config = self.tmp / "billing.toml"
        self.key = self.tmp / "key"
        self.key.write_text("sk-test-123\n")
        self.key.chmod(0o600)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def bill(self, text):
        self.config.write_text(text)
        return invoke.billing(self.config)

    def test_no_file_is_the_subscription(self):
        self.assertEqual(invoke.billing(self.tmp / "absent.toml"), invoke.Billing())
        self.assertEqual(invoke.Billing().line(), "billing: subscription (D-030)")

    def test_api(self):
        bill = self.bill(f'billing = "api"\nkey_file = "{self.key}"\n')
        self.assertEqual(bill, invoke.Billing(invoke.API, self.key))
        self.assertEqual(bill.key(), "sk-test-123")
        self.assertIn(str(self.key), bill.line())
        self.assertNotIn("sk-test", bill.line())   # the line names the file, never the key

    def test_subscription_spelled_out(self):
        self.assertEqual(self.bill('billing = "subscription"\n'), invoke.Billing())
        self.assertEqual(self.bill('## prose only, every setting commented out\n# billing = "subscription"\n'),
                         invoke.Billing())   # the seeded template as shipped (rule 32, T-103)

    def test_refused(self):
        loose = self.tmp / "loose"
        loose.write_text("sk-test\n")
        loose.chmod(0o644)
        empty = self.tmp / "empty"
        empty.write_text("")
        empty.chmod(0o600)
        for text in ('billing = "api"\n',                                          # no key_file
                     f'billing = "api"\nkey_file = "{self.tmp / "absent"}"\n',     # unreadable
                     f'billing = "api"\nkey_file = "{loose}"\n',                   # not 0600
                     f'billing = "api"\nkey_file = "{empty}"\n',                   # empty
                     'billing = "API"\n',                                          # unknown value
                     f'billing = "subscription"\nkey_file = "{self.key}"\n',       # a key the path ignores
                     f'key_file = "{self.key}"\n',                             # a key file without the API path
                     f'billing = "api"\nkey_file = "{self.key}"\nfallback = true\n',  # unknown key
                     'billing = api\n'):                                           # not TOML
            with self.subTest(text=text), self.assertRaises(invoke.BillingError):
                self.bill(text)

    def test_default_path_follows_xdg(self):
        self.assertEqual(invoke.billing_config({"XDG_CONFIG_HOME": "/x", "HOME": "/h"}),
                         pathlib.Path("/x/fuguhiki/billing.toml"))
        self.assertEqual(invoke.billing_config({"HOME": "/h"}), pathlib.Path("/h/.config/fuguhiki/billing.toml"))


class Parse(unittest.TestCase):
    def test_success(self):
        out = invoke.parse(event_array(result_event()), MODEL)
        self.assertEqual(out.status, invoke.OK)
        self.assertEqual(out.answer, {"verdict": "CLEAN"})
        self.assertEqual(out.billed_models, [MODEL])
        self.assertEqual(out.cost_usd, 0.01)
        self.assertEqual(out.tokens, {"input": 2, "cache_read": 300, "cache_write": 1500, "output": 40})

    def test_tokens_absent_and_summed(self):
        result = result_event()
        del result["usage"]
        self.assertIsNone(invoke.parse(event_array(result), MODEL).tokens)
        one = {"input": 1, "cache_read": 2, "cache_write": 3, "output": 4}
        self.assertEqual(invoke.add_tokens(None, one), one)
        self.assertEqual(invoke.add_tokens(one, None), one)
        self.assertEqual(invoke.add_tokens(one, one), {"input": 2, "cache_read": 4, "cache_write": 6, "output": 8})
        self.assertEqual(invoke.token_line(one), "tokens: 6 in (2 cache read, 3 cache write), 4 out")
        self.assertEqual(invoke.token_line(None), "tokens: not recorded")

    def test_safeguard_notice_is_inconclusive(self):
        out = invoke.parse(event_array(result_event(), extra=[NOTICE]), MODEL)
        self.assertEqual(out.status, invoke.INCONCLUSIVE)
        self.assertEqual(out.notices, [NOTICE["content"]])
        self.assertIsNone(out.answer)

    def test_safeguard_stop_counts_the_withheld_findings(self):
        """T-121: the findings of a stopped call's output are counted, never handed on (D-037)."""
        found = {"verdict": "FLAGGED", "findings": [{"severity": "HIGH"}, {"severity": "LOW"}]}
        out = invoke.parse(event_array(result_event(structured=found), extra=[NOTICE]), MODEL)
        self.assertEqual((out.status, out.withheld, out.answer), (invoke.INCONCLUSIVE, 2, None))
        for odd in ({"verdict": "FLAGGED", "findings": "two"}, ["not", "a", "dict"]):
            self.assertEqual(invoke.parse(event_array(result_event(structured=odd), extra=[NOTICE]), MODEL).withheld,
                             0)
        self.assertEqual(invoke.parse(event_array(result_event(structured=found)), MODEL).withheld, 0)

    def test_safety_stops_count_is_inconclusive(self):
        out = invoke.parse(event_array(result_event(safety_stops=1)), MODEL)  # no informational event
        self.assertEqual(out.status, invoke.INCONCLUSIVE)
        self.assertTrue(any("safety_stops: 1" in n for n in out.notices))
        self.assertIsNone(out.answer)

    def test_safety_stops_zero_stays_ok(self):
        out = invoke.parse(event_array(result_event(safety_stops=0)), MODEL)
        self.assertEqual(out.status, invoke.OK)

    def test_model_mismatch_is_error(self):
        out = invoke.parse(event_array(result_event(model="claude-sonnet-5-5")), MODEL)
        self.assertEqual(out.status, invoke.ERROR)
        self.assertTrue(any("not the requested" in r for r in out.reasons))

    def test_single_object_not_array(self):
        out = invoke.parse(json.dumps(result_event()), MODEL)
        self.assertEqual(out.status, invoke.ERROR)
        self.assertTrue(any("event array" in r for r in out.reasons))

    def test_no_result_event(self):
        out = invoke.parse(json.dumps([{"type": "system", "subtype": "init", "model": MODEL}]), MODEL)
        self.assertEqual(out.status, invoke.ERROR)
        self.assertTrue(any("no result event" in r for r in out.reasons))

    def test_is_error_names_the_api_text(self):
        result = dict(result_event(is_error=True), result="API Error: 400 This API key is not scoped\n" + "x" * 900)
        reasons = invoke.parse(event_array(result), MODEL).reasons
        self.assertIn("result is_error with subtype 'success': API Error: 400 This API key is not scoped x", reasons[0])
        self.assertLess(len(reasons[0]), 400)   # cut short, one line

    def test_is_error_result(self):
        out = invoke.parse(event_array(result_event(is_error=True, subtype="error_during_execution")), MODEL)
        self.assertEqual(out.status, invoke.ERROR)

    def test_no_structured_output(self):
        ev = result_event()
        del ev["structured_output"]
        out = invoke.parse(event_array(ev), MODEL)
        self.assertEqual(out.status, invoke.ERROR)
        self.assertTrue(any("structured_output" in r for r in out.reasons))

    def test_an_answer_of_another_shape_is_an_error(self):   # D-240
        schema = {"type": "object", "required": ["verdict", "findings"], "properties": {
            "verdict": {"type": "string", "enum": ["CLEAN", "FLAGGED"]}, "hints": {"type": "array"},
            "findings": {"type": "array", "items": {"type": "object", "required": ["n"], "properties": {"n": {"type": "integer"}}}}}}
        for answer, status in (({"verdict": "CLEAN", "findings": [{"n": 1}]}, invoke.OK),
                               ({"verdict": "CLEAN", "findings": [], "hints": 7}, invoke.OK),   # nobody has to give one
                               ({"verdict": "FINE", "findings": []}, invoke.ERROR), ({"verdict": "CLEAN"}, invoke.ERROR),
                               ({"verdict": "CLEAN", "findings": 3}, invoke.ERROR), ({"verdict": "CLEAN", "findings": ["x"]}, invoke.ERROR),
                               ({"verdict": "CLEAN", "findings": [{"n": True}]}, invoke.ERROR), (["CLEAN"], invoke.ERROR)):
            with self.subTest(answer=answer):
                self.assertEqual(invoke.parse(event_array(result_event(structured=answer)), MODEL, schema).status, status)

    def test_not_json(self):
        self.assertEqual(invoke.parse("[" * 200_000, MODEL).status, invoke.ERROR)   # nested past what Python reads
        out = invoke.parse("not json at all", MODEL)
        self.assertEqual(out.status, invoke.ERROR)
        self.assertTrue(any("not JSON" in r for r in out.reasons))

    def test_notice_records_even_on_error(self):
        out = invoke.parse(event_array(result_event(model="claude-sonnet-5-5"), extra=[NOTICE]), MODEL)
        self.assertEqual(out.status, invoke.ERROR)       # model mismatch is an integrity failure
        self.assertEqual(out.notices, [NOTICE["content"]])  # but the notice is still recorded


# The stub records where it ran and what it saw, to a path baked into the script. It cannot rely on an environment
# variable to find that path: child_env strips everything but HOME/PATH/LANG, which is exactly what the test checks.
STUB = """\
#!/usr/bin/env python
import json, os, sys
sys.stdin.read()
record = {{"cwd": os.getcwd(), "argv": sys.argv[1:],
          "env_keys": sorted(os.environ), "leaked": "CLAUDE_EFFORT" in os.environ}}
open({record!r}, "w").write(json.dumps(record))
sys.stdout.write({output!r})
"""


class Run(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fuguhiki-test-")
        self.record = pathlib.Path(self.tmp, "record.json")
        # the owner's own billing.toml never reaches a stub (D-143)
        patcher = mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": self.tmp})
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _stub(self, name, body):
        path = pathlib.Path(self.tmp, name)
        path.write_text(body)
        path.chmod(0o755)
        return str(path)

    def test_run_success_and_isolation(self):
        stub = self._stub("claude", STUB.format(record=str(self.record), output=event_array(result_event())))
        # CLAUDE_EFFORT is set in the parent; the child must not see it (D-031).
        old = os.environ.get("CLAUDE_EFFORT")
        os.environ["CLAUDE_EFFORT"] = "xhigh"
        try:
            out = invoke.run("PROMPT", MODEL, "SYS", SCHEMA, timeout=30, claude=stub)
        finally:
            if old is None:
                del os.environ["CLAUDE_EFFORT"]
            else:
                os.environ["CLAUDE_EFFORT"] = old
        self.assertEqual(out.status, invoke.OK)
        rec = json.loads(self.record.read_text())
        self.assertNotIn("fuguhiki-test", rec["cwd"])             # not the caller's cwd
        self.assertTrue(os.path.basename(rec["cwd"]).startswith("fuguhiki-"))  # the fresh temp cwd
        self.assertFalse(os.path.exists(rec["cwd"]))              # removed after the call
        self.assertFalse(rec["leaked"])                           # CLAUDE_EFFORT did not reach the child
        self.assertEqual(set(rec["env_keys"]), set(invoke.ENV_KEYS))

    def test_api_key_in_the_environment_not_the_argv(self):
        key = pathlib.Path(self.tmp, "key")
        key.write_text("sk-test-123\n")
        key.chmod(0o600)
        pathlib.Path(self.tmp, "fuguhiki").mkdir()
        pathlib.Path(self.tmp, "fuguhiki", "billing.toml").write_text(f'billing = "api"\nkey_file = "{key}"\n')
        stub = self._stub("claude", STUB.format(record=str(self.record), output=event_array(result_event())))
        self.assertEqual(invoke.run("PROMPT", MODEL, "SYS", SCHEMA, timeout=30, claude=stub).status, invoke.OK)
        rec = json.loads(self.record.read_text())
        self.assertEqual(set(rec["env_keys"]), {*invoke.ENV_KEYS, "ANTHROPIC_API_KEY"})
        self.assertNotIn("sk-test", json.dumps(rec["argv"]))
        # wrapped, the sandbox gets the key inside (`sandbox.reviewer_argv`); bwrap's own environment does not
        invoke.run("PROMPT", MODEL, "SYS", SCHEMA, timeout=30, claude="claude", wrap=lambda c: [stub, *c])
        self.assertEqual(set(json.loads(self.record.read_text())["env_keys"]), set(invoke.ENV_KEYS))

    def test_timeout_is_error_and_kills_group(self):
        sleeper = self._stub("sleeper", "#!/usr/bin/env python\n"
                             f"import os, time\nopen({str(self.record)!r}, 'w').write(str(os.getpid()))\n"
                             "time.sleep(60)\n")
        start = time.time()
        out = invoke.run("PROMPT", MODEL, "SYS", SCHEMA, timeout=1, claude=sleeper)
        self.assertEqual(out.status, invoke.ERROR)
        self.assertLess(time.time() - start, 30)
        pid = int(self.record.read_text())
        time.sleep(0.2)
        with self.assertRaises(ProcessLookupError):  # the killed child is gone
            os.kill(pid, 0)

    def test_nonzero_exit_is_error(self):
        failer = pathlib.Path(self.tmp, "failer")
        failer.write_text("#!/bin/sh\nexit 3\n")
        failer.chmod(0o755)
        out = invoke.run("PROMPT", MODEL, "SYS", SCHEMA, timeout=30, claude=str(failer))
        self.assertEqual(out.status, invoke.ERROR)
        self.assertTrue(any("exited 3" in r for r in out.reasons))

    def test_nonzero_exit_names_the_api_error(self):
        events = json.dumps([{"type": "result", "subtype": "success", "is_error": True,
                              "result": "API Error: 400 You have reached your specified API usage limits."}])
        failer = pathlib.Path(self.tmp, "failer")
        failer.write_text(f"#!/bin/sh\ncat >/dev/null\nprintf '%s' '{events}'\nexit 1\n")
        failer.chmod(0o755)
        out = invoke.run("PROMPT", MODEL, "SYS", SCHEMA, timeout=30, claude=str(failer))
        self.assertEqual(out.status, invoke.ERROR)
        self.assertTrue(any("exited 1" in r for r in out.reasons))
        self.assertTrue(any("usage limits" in r for r in out.reasons), out.reasons)

    def test_nonzero_exit_keeps_tokens_and_tool_calls(self):
        # S19 run 3: a call that ran 38 turns and exited 1 recorded 0 tokens and no tool call, so its reads went
        # unchecked by review.outside
        events = json.dumps([
            {"type": "assistant", "message": {"content": [
                {"type": "tool_use", "name": "Read", "input": {"file_path": "/etc/passwd"}}]}},
            {"type": "result", "subtype": "error_max_structured_output_retries", "is_error": True,
             "modelUsage": {MODEL: {}, "claude-opus-4-8": {}},
             "usage": {"input_tokens": 54, "cache_creation_input_tokens": 37194, "cache_read_input_tokens": 140649,
                       "output_tokens": 10914}}])
        failer = pathlib.Path(self.tmp, "failer")
        failer.write_text(f"#!/bin/sh\ncat >/dev/null\nprintf '%s' '{events}'\nexit 1\n")
        failer.chmod(0o755)
        out = invoke.run("PROMPT", MODEL, "SYS", SCHEMA, timeout=30, claude=str(failer))
        self.assertEqual(out.status, invoke.ERROR)
        self.assertIsNone(out.answer)
        self.assertEqual(out.tokens, {"input": 54, "cache_read": 140649, "cache_write": 37194, "output": 10914})
        self.assertEqual(out.tool_calls, [["Read", "/etc/passwd"]])
        self.assertEqual(out.billed_models, sorted([MODEL, "claude-opus-4-8"]))
        self.assertTrue(out.reasons[0].startswith("claude exited 1"), out.reasons)
        self.assertTrue(any("error_max_structured_output_retries" in r for r in out.reasons), out.reasons)

    def test_line_numbers_are_the_read_tools_own(self):   # D-235
        def log(path, text):
            return [{"message": {"content": [{"type": "tool_use", "id": "t", "name": "Read", "input": {"file_path": path}}]}},
                    {"message": {"content": [{"type": "tool_result", "tool_use_id": "t", "content": text}]}}]
        self.assertEqual(invoke.lines_read(log("a.py", "     1\tx\n     2\ty\n")), {"a.py": {1, 2}})
        self.assertEqual(invoke.lines_read(log("a.py", "9" * 5000 + "\tx\n")), {"a.py": set()})
        self.assertEqual(invoke.lines_read(log("a.IPYNB", "1\tx\n2\ty\n")), {})


if __name__ == "__main__":
    unittest.main()
