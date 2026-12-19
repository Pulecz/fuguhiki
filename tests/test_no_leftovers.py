"""tools/no_leftovers.py: the suite's private TMPDIR must come back empty (standard rule 35)."""
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

TOOL = pathlib.Path(__file__).resolve().parents[1] / "tools" / "no_leftovers.py"
LEAVE = "import os, pathlib; pathlib.Path(os.environ['TMPDIR'], 'left.bin').write_bytes(b'x' * 5000)"


class NoLeftovers(unittest.TestCase):
    def run_tool(self, *cmd):
        base = tempfile.TemporaryDirectory()
        self.addCleanup(base.cleanup)
        env = dict(os.environ, TMPDIR=base.name)
        res = subprocess.run([sys.executable, "-I", str(TOOL), *cmd], env=env, capture_output=True, text=True,
                             stdin=subprocess.DEVNULL, timeout=60)
        return res, pathlib.Path(base.name)

    def test_clean_run_passes_and_removes_its_dir(self):
        res, base = self.run_tool("--", sys.executable, "-c", "import os; print(os.environ['TMPDIR'])")
        self.assertEqual(res.returncode, 0, res.stderr)
        private = pathlib.Path(res.stdout.strip())
        self.assertEqual(private.parent, base)
        self.assertTrue(private.name.startswith("fuguhiki-suite-"))
        self.assertEqual(list(base.iterdir()), [])

    def test_leftover_fails_and_is_kept_with_its_size(self):
        res, base = self.run_tool("--", sys.executable, "-c", LEAVE)
        self.assertEqual(res.returncode, 1)
        (private,) = base.iterdir()
        self.assertEqual([p.name for p in private.iterdir()], ["left.bin"])
        self.assertIn(f"1 entries left in {private}", res.stderr)
        self.assertRegex(res.stderr, r"left\.bin: \d+ bytes")

    def test_failing_command_keeps_its_own_code(self):
        res, base = self.run_tool("--", sys.executable, "-c", "raise SystemExit(3)")
        self.assertEqual(res.returncode, 3)
        self.assertEqual(list(base.iterdir()), [])
        res, base = self.run_tool("--", sys.executable, "-c", LEAVE + "; raise SystemExit(3)")
        self.assertEqual(res.returncode, 3)
        self.assertIn("left.bin", res.stderr)

    def test_usage(self):
        for args in ((), ("--",), (sys.executable, "-c", "pass")):
            res, base = self.run_tool(*args)
            self.assertEqual(res.returncode, 2, args)
            self.assertIn("usage:", res.stderr)
            self.assertEqual(list(base.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
