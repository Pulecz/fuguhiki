"""Tests for fuguhiki/terminal.py and its use (D-230): a name in the audited code writes one line on the terminal, its
control characters shown as escapes, and a name that is not UTF-8 ends no run."""
import ast
import contextlib
import io
import pathlib
import unittest

from fuguhiki import cli, terminal


class Shown(unittest.TestCase):
    def test_what_does_not_print_is_escaped_and_the_rest_kept(self):
        for text, want in {"plain \u00e9 \u65e5": "plain \u00e9 \u65e5", "a\x1b[2Kb": "a\\x1b[2Kb", "a\nfast: pass": "a\\nfast: pass",
                           "r\udce9.sh": "r\\udce9.sh", "x\u202egpj": "x\\u202egpj", "t\tb": "t\\tb"}.items():
            self.assertEqual(terminal.shown(text), want)
            terminal.shown(text).encode("utf-8")

    def test_say_writes_one_line_per_argument(self):
        out = io.StringIO()
        terminal.say("one\ntwo", "three", file=out)
        self.assertEqual(out.getvalue(), "one\\ntwo\nthree\n")

    def test_the_command_line_prints_through_say(self):
        """Only JSON, which escapes for itself, and the stamp, fuguhiki's own text, go to print()."""
        tree = ast.parse(pathlib.Path(cli.__file__).read_text())
        bare = [ast.unparse(n.args[0].func) for n in ast.walk(tree)
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "print"]
        self.assertEqual(sorted(set(bare)), ["json.dumps", "stamp.make"])


class Fast(unittest.TestCase):
    def test_a_hit_cannot_write_a_line_of_its_own(self):
        from fuguhiki.own import fast
        hit = fast.Hit("shell", "k", "shell error: x\x1b[1A\nfast: pass", blocks=True)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            cli.say(f"fast: BLOCKS: {hit.text}")
        self.assertEqual(out.getvalue().count("\n"), 1)


if __name__ == "__main__":
    unittest.main()
