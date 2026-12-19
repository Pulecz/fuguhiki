"""T-117, D-211: `cleanup.remove_tree` removes a scratch tree with read-only directories (Go's module cache makes them
0555), never changes a symlink's target, and raises instead of leaving a tree behind; no `ignore_errors=True` is left
in the code to swallow a failed removal again (journal 0147: 471M left in /tmp)."""
import os
import pathlib
import re
import shutil
import stat
import tempfile
import unittest
from unittest import mock

from fuguhiki import cleanup

ROOT = pathlib.Path(__file__).resolve().parents[1]


class RemoveTree(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-cleanup-test-"))
        self.addCleanup(cleanup.remove_tree, self.tmp)

    def test_read_only_directories_and_files_are_removed(self):
        tree = self.tmp / "scratch"
        mod = tree / "home" / "go" / "pkg" / "mod" / "golang.org" / "x" / "net@v0.52.0"
        mod.mkdir(parents=True)
        (mod / "go.mod").write_text("module golang.org/x/net\n")
        (mod / "go.mod").chmod(0o444)
        locked = tree / "locked"
        locked.mkdir()
        (locked / "inside").write_text("x\n")
        locked.chmod(0o000)                                   # cannot even be listed
        for d in (mod, mod.parent, mod.parent.parent):
            d.chmod(0o555)
        with self.assertRaises(PermissionError):              # the shape that leaked: plain rmtree fails on it
            shutil.rmtree(tree)
        cleanup.remove_tree(tree)
        self.assertFalse(os.path.lexists(tree))

    def test_a_symlink_s_target_is_never_changed(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "keep").write_text("x\n")
        outside.chmod(0o555)
        self.addCleanup(outside.chmod, 0o755)
        tree = self.tmp / "scratch"
        tree.mkdir()
        (tree / "link").symlink_to(outside, target_is_directory=True)
        cleanup.remove_tree(tree)
        self.assertFalse(os.path.lexists(tree))
        self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o555)
        self.assertTrue((outside / "keep").is_file())
        cleanup.remove_tree(self.tmp / "link-alone")         # a path already gone is fine
        (self.tmp / "link-alone").symlink_to(outside, target_is_directory=True)
        cleanup.remove_tree(self.tmp / "link-alone")          # a link itself: removed as a link
        self.assertTrue((outside / "keep").is_file())

    def test_a_failed_removal_raises(self):
        tree = self.tmp / "scratch"
        (tree / "a").mkdir(parents=True)
        with mock.patch.object(cleanup.shutil, "rmtree", side_effect=OSError("device busy")), \
                self.assertRaisesRegex(OSError, "device busy"):
            cleanup.remove_tree(tree)


class NoSwallowedRemoval(unittest.TestCase):
    def test_no_ignore_errors_in_the_code(self):
        """Every scratch removal goes through `cleanup.remove_tree`, which raises; `ignore_errors=True` hid the leak."""
        hits = []
        for path in sorted([*(ROOT / "fuguhiki").rglob("*.py"), *(ROOT / "tools").rglob("*.py")]):
            for n, line in enumerate(path.read_text().splitlines(), 1):
                if re.search(r"ignore_errors\s*=\s*True", line) and path.name != "cleanup.py":
                    hits.append(f"{path.relative_to(ROOT)}:{n}")
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
