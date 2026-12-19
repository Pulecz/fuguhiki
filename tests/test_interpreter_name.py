"""The interpreter is `python`, never the versioned name (python_lesson_learned interpreter.md)."""

import pathlib
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Built from parts so this file does not match its own search.
WRONG = "python" + "3"
# CLAUDE.md carries the KB block, which names the wrong form on purpose. standard.mk is the
# standard's file, replaced by its upgrade; its hook calls the fast pass by that name (rule 17).
EXEMPT = ["CLAUDE.md", "standard.mk"]


class InterpreterName(unittest.TestCase):
    def test_no_versioned_interpreter_name(self) -> None:
        pathspec = ["--"] + [f":(exclude){p}" for p in EXEMPT]
        found = subprocess.run(
            ["git", "-C", str(ROOT), "grep", "-n", "-I", "--untracked", WRONG, *pathspec],
            capture_output=True,
            text=True,
        )
        # git grep exits 1 when nothing matches; anything else is a real error.
        self.assertIn(found.returncode, (0, 1), found.stderr)
        self.assertEqual(found.stdout, "", f"use `python`, not `{WRONG}`:\n{found.stdout}")


if __name__ == "__main__":
    unittest.main()
