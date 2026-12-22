"""T-006: the tag-pin check (fuguhiki/tagpin.py, D-017, D-056). A file:// repo whose tag is force-moved is flagged
MOVED on the next look, an unmoved tag is SAME, and the pin is never rewritten by a look."""

import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest

from fuguhiki import gitrange, pr, tagpin


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args], check=True,
                          capture_output=True, text=True, env=gitrange.git_env(), stdin=subprocess.DEVNULL).stdout


class TagPin(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-tagpin-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.repo = self.tmp / "up"
        self.repo.mkdir()
        git(self.repo, "init", "-q")
        (self.repo / "a").write_text("1\n")
        git(self.repo, "add", "a")
        git(self.repo, "commit", "-qm", "one")
        self.first = git(self.repo, "rev-parse", "HEAD").strip()
        git(self.repo, "tag", "-a", "-m", "release", "v1")    # annotated: ls-remote must be peeled
        git(self.repo, "tag", "v0")                              # lightweight
        (self.repo / "a").write_text("2\n")
        git(self.repo, "commit", "-qam", "two")
        self.second = git(self.repo, "rev-parse", "HEAD").strip()
        self.url = f"file://{self.repo}"
        self.pins_path = self.tmp / "state" / "pins.json"

    def look(self, tag):
        pins = tagpin.Pins(self.pins_path)
        status = pins.check(self.url, tag, tagpin.resolve(self.url, tag))
        pins.save()
        return status, pins

    def test_resolve_peels_and_misses(self):
        self.assertEqual(tagpin.resolve(self.url, "v1"), self.first)
        self.assertEqual(tagpin.resolve(self.url, "v0"), self.first)
        self.assertIsNone(tagpin.resolve(self.url, "v9"))

    def test_unmoved_tag_is_same(self):
        self.assertEqual(self.look("v1")[0], tagpin.NEW)
        self.assertEqual(self.look("v1")[0], tagpin.SAME)
        self.assertEqual(self.pins_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.pins_path.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(sorted(p.name for p in self.pins_path.parent.iterdir()),
                         ["pins.json", "pins.json.lock"])   # no temp file left

    def test_force_moved_tag_is_flagged_and_stays_flagged(self):
        self.look("v1")
        git(self.repo, "tag", "-f", "-a", "-m", "moved", "v1", self.second)
        status, pins = self.look("v1")
        self.assertEqual(status, tagpin.MOVED)
        self.assertEqual(pins.moved, [{"repo": self.url, "tag": "v1", "pinned": self.first, "now": self.second}])
        self.assertEqual(self.look("v1")[0], tagpin.MOVED)   # a look never re-pins
        doc = json.loads(self.pins_path.read_text())
        self.assertEqual(doc["pins"][tagpin.Pins.key(self.url, "v1")]["commit"], self.first)

    def test_moved_to_an_older_commit_is_flagged(self):
        git(self.repo, "tag", "v2", self.second)
        self.look("v2")
        git(self.repo, "tag", "-f", "v2", self.first)    # tagpoint's date test passes this one
        self.assertEqual(self.look("v2")[0], tagpin.MOVED)

    def test_refuses_what_it_cannot_trust(self):
        with self.assertRaises(tagpin.PinError):
            tagpin.Pins(self.pins_path).check(self.url, "v1", "HEAD")
        with self.assertRaises(pr.PrError):
            tagpin.resolve("ext::sh -c touch% /tmp/x", "v1")
        self.pins_path.parent.mkdir(parents=True)
        self.pins_path.write_text('{"schema": 0}')
        with self.assertRaises(tagpin.PinError):
            tagpin.Pins(self.pins_path)

\
    def test_two_runs_at_once_keep_both_pins_and_see_a_move(self):
        """D-234: both read the file before either wrote it."""
        first, second = tagpin.Pins(self.pins_path), tagpin.Pins(self.pins_path)
        first.check(self.url, "v1", "a" * 40)
        first.check(self.url, "v2", "b" * 40)
        second.check(self.url, "v2", "c" * 40)
        second.check(self.url, "v3", "d" * 40)
        first.save()
        second.save()
        pins = tagpin.Pins(self.pins_path).pins
        self.assertEqual({k.rpartition(" ")[2]: p["commit"][0] for k, p in pins.items()}, {"v1": "a", "v2": "b", "v3": "d"})
        self.assertEqual([(m["tag"], m["pinned"][0], m["now"][0]) for m in second.moved], [("v2", "b", "c")])


if __name__ == "__main__":
    unittest.main()
