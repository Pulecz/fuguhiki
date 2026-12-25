"""Tests for fuguhiki/gitrange.py on synthetic repos (T-009 done-when; D-038, S5).

Every repo is built in a temp dir by git with the owner's config replaced, so no signing or driver of the owner's
runs. Configured diff commands only `touch` a marker; each trap has a positive control that springs it with plain
`git show`, so a quiet marker means the adapter avoided it, not that the trap was broken.
"""
import ast
import http.server
import os
import pathlib
import shutil
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

from fuguhiki import gitrange
from fuguhiki.own import review

ENV = {
    "HOME": os.environ["HOME"], "PATH": os.environ["PATH"], "LANG": "C.UTF-8",
    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "Real Author", "GIT_AUTHOR_EMAIL": "real@example.com",
    "GIT_COMMITTER_NAME": "Real Author", "GIT_COMMITTER_EMAIL": "real@example.com",
}


def git(repo, *args, data=None):
    out = subprocess.run(["git", "-C", str(repo), *args], env=ENV, capture_output=True, check=True, input=data)
    return out.stdout


class Repo:
    """A throwaway repo: `commit({path: bytes or str}, message)` writes the files, commits, returns the full id."""

    def __init__(self, root):
        self.path = pathlib.Path(root, "repo")
        self.path.mkdir()
        git(self.path, "init", "-q", "-b", "main")

    def commit(self, files, message="change"):
        for name, content in files.items():
            target = self.path / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content if isinstance(content, bytes) else content.encode())
        git(self.path, "add", "-A")
        git(self.path, "commit", "-q", "--allow-empty", "-m", message)
        return git(self.path, "rev-parse", "HEAD").decode().strip()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fuguhiki-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.repo = Repo(self.tmp)
        self.base = self.repo.commit({"a.txt": "base\n"}, "base")


class Normal(Base):
    def test_one_commit_one_chunk(self):
        sha = self.repo.commit({"a.txt": "base\nhello\n"}, "add hello")
        self.assertEqual(gitrange.commits(self.repo.path, self.base, "HEAD"), [sha])
        u = gitrange.unit(self.repo.path, sha)
        self.assertEqual(u.commit, sha)
        self.assertIn("add hello", u.header)
        self.assertIn("Author:     Real Author <real@example.com>", u.header)
        self.assertIn("a.txt | 1 +", u.header)            # the stat is in the header
        self.assertEqual(len(u.chunks), 1)
        self.assertTrue(u.chunks[0].startswith("diff --git a/a.txt b/a.txt"))
        self.assertIn("+hello", u.chunks[0])
        self.assertEqual(u.unread, [])
        self.assertFalse(u.oversize)

    def test_root_commit_is_a_unit_of_its_own(self):
        u = gitrange.unit(self.repo.path, self.base)
        self.assertIn("+base", u.chunks[0])

    def test_empty_commit_keeps_its_header_for_review(self):
        sha = self.repo.commit({}, "nothing but a message")
        u = gitrange.unit(self.repo.path, sha)
        self.assertEqual(u.chunks, [""])
        self.assertIn("nothing but a message", u.header)

    def test_units_cover_the_range_oldest_first(self):
        first = self.repo.commit({"b.txt": "1\n"}, "first")
        second = self.repo.commit({"b.txt": "2\n"}, "second")
        self.assertEqual([u.commit for u in gitrange.units(self.repo.path, self.base, second)], [first, second])


class HiddenSubmodule(Base):
    """D-270: `ignore = all` in the project's own .gitmodules takes a submodule out of what git prints."""

    def test_a_moved_submodule_is_shown_although_the_project_hides_it(self):
        ids = ("1" * 40, "2" * 40)
        self.repo.commit({".gitmodules": "[submodule \"s\"]\n\tpath = s\n\tignore = all\n"})
        for sha in ids:
            git(self.repo.path, "update-index", "--add", "--cacheinfo", f"160000,{sha},s")
            git(self.repo.path, "commit", "-q", "-m", "only the submodule")
        head = git(self.repo.path, "rev-parse", "HEAD").decode().strip()
        self.assertEqual(git(self.repo.path, "show", "--format=", "--patch", head), b"")       # the trap works
        unit = gitrange.unit(self.repo.path, head)
        self.assertIn(ids[1], "".join(unit.chunks))
        self.assertEqual(review.changed_files(self.repo.path, f"{head}~1", head), ["s"])
        sections, left = review.range_diff(self.repo.path, f"{head}~1", head)
        self.assertEqual([name for name, _ in sections], ["s"])
        self.assertIn(ids[1], sections[0][1])

    def test_every_diff_names_the_option(self):
        """One call without it is one way around the whole look, so the sources are read for it."""
        asks, lacking = 0, []
        root = pathlib.Path(__file__).resolve().parent.parent
        for path in sorted([*(root / "fuguhiki").rglob("*.py"), *(root / "tools").glob("*.py")]):
            for node in ast.walk(ast.parse(path.read_text())):
                parts = getattr(node, "args", []) if isinstance(node, ast.Call) else getattr(node, "elts", [])
                words = {p.value for p in parts if isinstance(p, ast.Constant)}
                scanner = any(isinstance(p, ast.Name) and p.id == "scanner" for p in parts)      # another program's `diff`
                if words & {"diff", "diff-tree", "diff-index", "diff-files"} and len(parts) > 2 and not scanner:
                    asks += 1
                    if "EVERY_PATH" not in ast.unparse(node):
                        lacking.append(f"{path.name}:{node.lineno}")
        self.assertEqual(lacking, [])
        self.assertGreaterEqual(asks, 5)   # in the package; the lab has one more in its tools
        self.assertIn(gitrange.EVERY_PATH, gitrange.SHOW_FLAGS)


class Chunked(Base):
    def test_sections_grouped_under_the_limit(self):
        files = {f"f{i}.txt": f"line {i}\n" * 40 for i in range(3)}
        sha = self.repo.commit(files, "three files")
        whole = gitrange.unit(self.repo.path, sha)
        header = len(whole.header.encode())
        section = max(len(s) for s in gitrange.split(whole.chunks[0].encode())[1])
        limit = header + 2 * section  # room for two sections per chunk, not three
        u = gitrange.unit(self.repo.path, sha, chunk_bytes=limit)
        self.assertEqual(len(u.chunks), 2)
        for chunk in u.chunks:
            self.assertTrue(chunk.startswith("diff --git "))
            self.assertLessEqual(header + len(chunk.encode()), limit)
        self.assertEqual("".join(u.chunks), whole.chunks[0])  # nothing lost or reordered
        self.assertEqual(u.unread, [])

    def test_section_over_the_limit_is_listed_unread(self):
        sha = self.repo.commit({"small.txt": "s\n", "big.txt": "x" * 5000 + "\n"}, "one big file")
        header = len(gitrange.unit(self.repo.path, sha).header.encode())
        u = gitrange.unit(self.repo.path, sha, chunk_bytes=header + 1000)
        self.assertEqual([(r.what, r.reason) for r in u.unread],
                         [("diff --git a/big.txt b/big.txt", gitrange.OVER_CHUNK)])
        self.assertEqual(len(u.chunks), 1)
        self.assertIn("+s", u.chunks[0])
        self.assertNotIn("xxxx", u.chunks[0])

    def test_header_over_the_limit_reads_nothing(self):
        sha = self.repo.commit({"a.txt": "base\nz\n"}, "m" * 3000)
        u = gitrange.unit(self.repo.path, sha, chunk_bytes=2000)
        self.assertEqual(u.chunks, [])
        self.assertEqual([r.reason for r in u.unread], [gitrange.HEADER_OVER_CHUNK])


class UnreadHostScan(Base):
    """T-043, D-090: an over-chunk section is still scanned for URL hosts its added lines bring in."""

    def big(self, urls):
        return "".join(f'{{"url": "{u}"}}\n' for u in urls) + "x" * 5000 + "\n"

    def test_new_host_is_named(self):
        old = self.big(["https://github.com/a/1.tar.gz"])
        self.repo.commit({"meta.json": old}, "base")
        sha = self.repo.commit({"meta.json": self.big(["https://github.com/a/2.tar.gz", "https://Mirror.Example/b"])},
                               "sync")
        header = len(gitrange.unit(self.repo.path, sha).header.encode())
        u = gitrange.unit(self.repo.path, sha, chunk_bytes=header + 1000)
        (r,) = u.unread
        self.assertEqual(r.reason, gitrange.OVER_CHUNK)
        self.assertTrue(r.checked)
        self.assertEqual(r.urls, 2)
        self.assertEqual(r.new_hosts, ("mirror.example",))

    def test_same_hosts_give_none(self):
        self.repo.commit({"meta.json": self.big(["https://github.com/a/1.tar.gz"])}, "base")
        sha = self.repo.commit({"meta.json": self.big(["https://github.com/a/2.tar.gz"])}, "sync")
        header = len(gitrange.unit(self.repo.path, sha).header.encode())
        (r,) = gitrange.unit(self.repo.path, sha, chunk_bytes=header + 1000).unread
        self.assertEqual((r.checked, r.urls, r.new_hosts), (True, 1, ()))


class Oversize(Base):
    def test_unit_over_the_cap_is_not_read(self):
        sha = self.repo.commit({"huge.txt": "y" * 50_000 + "\n"}, "huge")
        u = gitrange.unit(self.repo.path, sha, unit_bytes=10_000)
        self.assertTrue(u.oversize)
        self.assertEqual(u.chunks, [])
        self.assertEqual(u.size, 10_001)  # reading stopped one byte past the cap
        self.assertEqual([(r.what, r.reason) for r in u.unread], [(sha, gitrange.OVER_UNIT)])
        self.assertIn("huge", u.header)  # header ended before the cut: kept for the report

    def test_at_the_cap_is_read(self):
        sha = self.repo.commit({"a.txt": "base\nq\n"}, "small")
        size = gitrange.unit(self.repo.path, sha).size
        self.assertFalse(gitrange.unit(self.repo.path, sha, unit_bytes=size).oversize)
        self.assertTrue(gitrange.unit(self.repo.path, sha, unit_bytes=size - 1).oversize)


class AuditedRepoFiles(Base):
    """What S5 measured: the audited repo's own files must not steer the material (D-038)."""

    def setUp(self):
        super().setUp()
        self.marks = pathlib.Path(self.tmp, "markers")
        self.marks.mkdir()

    def fired(self):
        names = sorted(p.name for p in self.marks.iterdir())
        for p in self.marks.iterdir():
            p.unlink()
        return names

    def test_diff_driver_and_external_diff_are_not_run(self):
        git(self.repo.path, "config", "diff.conv.textconv", f"touch {self.marks}/textconv; cat")
        git(self.repo.path, "config", "diff.ext.command", f"touch {self.marks}/command; true")
        script = pathlib.Path(self.tmp, "external.sh")
        script.write_text(f"#!/bin/sh\ntouch {self.marks}/external\n")
        script.chmod(0o755)
        git(self.repo.path, "config", "diff.external", str(script))
        self.repo.commit({".gitattributes": "a.txt diff=conv\nc.txt diff=ext\n", "c.txt": "c\n"}, "attributes")
        sha = self.repo.commit({"a.txt": "base\nraw-a\n", "c.txt": "c\nraw-c\n"}, "both")
        git(self.repo.path, "show", sha)  # positive control: the converter runs under plain git show
        self.assertIn("textconv", self.fired())
        git(self.repo.path, "diff", "HEAD~1", "HEAD")  # positive control: plain git diff runs the external diff
        self.assertIn("external", self.fired())
        u = gitrange.unit(self.repo.path, sha)
        self.assertEqual(self.fired(), [])
        self.assertIn("+raw-a", u.chunks[0])
        self.assertIn("+raw-c", u.chunks[0])

    def test_converter_selected_outside_the_tree_is_not_run(self):
        # $GIT_DIR/info/attributes is not replaced by --attr-source; --no-textconv is the wall here (D-038).
        git(self.repo.path, "config", "diff.conv.textconv", f"touch {self.marks}/textconv; cat")
        (self.repo.path / ".git" / "info").mkdir(exist_ok=True)
        (self.repo.path / ".git" / "info" / "attributes").write_text("a.txt diff=conv\n")
        sha = self.repo.commit({"a.txt": "base\nraw-a\n"}, "change")
        git(self.repo.path, "show", sha)  # positive control
        self.assertEqual(self.fired(), ["textconv"])
        u = gitrange.unit(self.repo.path, sha)
        self.assertEqual(self.fired(), [])
        self.assertIn("+raw-a", u.chunks[0])

    def test_no_diff_attribute_does_not_hide_text(self):
        self.repo.commit({".gitattributes": "*.py -diff\n", "b.py": "x = 1\n"}, "attributes")
        sha = self.repo.commit({"b.py": "x = 2\n"}, "change b.py")
        self.assertIn(b"Binary files a/b.py and b/b.py differ", git(self.repo.path, "show", sha))  # control
        u = gitrange.unit(self.repo.path, sha)
        self.assertIn("+x = 2", u.chunks[0])
        self.assertEqual(u.unread, [])

    def test_real_binary_is_listed_unread_and_still_shown(self):
        sha = self.repo.commit({"img.bin": b"real\0binary\n"}, "binary")
        u = gitrange.unit(self.repo.path, sha)
        self.assertEqual([(r.what, r.reason) for r in u.unread], [("diff --git a/img.bin b/img.bin", gitrange.BINARY)])
        self.assertIn("Binary files /dev/null and b/img.bin differ", u.chunks[0])

    def test_mailmap_does_not_rename_the_author(self):
        self.repo.commit({".mailmap": "Spoofed Name <spoof@example.com> Real Author <real@example.com>\n"})
        sha = self.repo.commit({"a.txt": "base\nm\n"}, "after mailmap")
        self.assertIn(b"Spoofed Name", git(self.repo.path, "show", sha))  # control
        u = gitrange.unit(self.repo.path, sha)
        self.assertIn("Real Author", u.header)
        self.assertNotIn("Spoofed", u.header)

    def test_bytes_that_are_not_utf8_stay_visible(self):
        sha = self.repo.commit({"a.txt": b"base\n\xff\xfe tail\n"}, "latin")
        self.assertIn("+\\xff\\xfe tail", gitrange.unit(self.repo.path, sha).chunks[0])

    def test_a_carriage_return_cannot_start_a_section(self):
        header, sections = gitrange.split(b"commit x\n\ndiff --git a/a b/a\n+one\rdiff --git a/fake b/fake\n+two\n")
        self.assertEqual(header, b"commit x\n\n")
        self.assertEqual(len(sections), 1)


class Merges(Base):
    def test_merge_shows_only_what_it_introduced(self):
        r = self.repo
        r.commit({"e.txt": "e\n", "f.txt": "f\n"}, "files")
        git(r.path, "checkout", "-q", "-b", "side")
        side = r.commit({"e.txt": "e\nside-work\n"}, "side")
        git(r.path, "checkout", "-q", "main")
        main = r.commit({"d.txt": "main-work\n"}, "main")
        git(r.path, "merge", "-q", "--no-ff", "--no-commit", "side")
        (r.path / "f.txt").write_text("f\nEVIL-MERGE\n")
        git(r.path, "add", "f.txt")
        git(r.path, "commit", "-q", "-m", "merge")
        merge = git(r.path, "rev-parse", "HEAD").decode().strip()
        shas = gitrange.commits(r.path, f"{main}~1", merge)
        self.assertEqual(set(shas), {side, main, merge})
        self.assertEqual(shas[-1], merge)  # parents before children
        u = gitrange.unit(r.path, merge)
        self.assertIn("EVIL-MERGE", u.chunks[0])
        self.assertNotIn("side-work", u.chunks[0])  # the side commit is its own unit


class MergesByHand(Base):
    """What a merger did by hand is shown (D-229): `side` is the stranger's branch, `main` moved on with a fix."""

    def setUp(self):
        super().setUp()
        path = self.repo.path
        self.repo.commit({"app.sh": "check=1\nb\nc\n"}, "app")
        git(path, "branch", "side")
        self.repo.commit({"app.sh": "check=2 # the fix\nb\nc\n"}, "fix on main")
        git(path, "checkout", "-q", "side")
        self.repo.commit({"feature.txt": "x\n"}, "feature")

    def merge(self, *args):
        git(self.repo.path, "merge", "-q", *args)
        return git(self.repo.path, "rev-parse", "HEAD").decode().strip()

    def test_a_merge_that_drops_the_other_side_shows_what_it_dropped(self):
        u = gitrange.unit(self.repo.path, self.merge("-s", "ours", "-m", "m", "main"))
        self.assertIn("-check=2 # the fix\n+check=1\n", u.chunks[0])
        self.assertEqual(u.unread, [])

    def test_an_honest_merge_shows_nothing(self):
        u = gitrange.unit(self.repo.path, self.merge("-m", "m", "main"))
        self.assertEqual((u.chunks, u.unread), ([""], []))

    def test_the_objects_a_merge_needs_never_reach_the_repo(self):
        sha = self.merge("-s", "ours", "-m", "m", "main")
        objects = self.repo.path / ".git" / "objects"
        before = sorted(p.relative_to(objects) for p in objects.rglob("*"))
        objects.chmod(0o500)      # git would print an error, no patch, and exit 0 when it cannot write there
        self.addCleanup(objects.chmod, 0o700)
        self.assertIn("+check=1", gitrange.unit(self.repo.path, sha).chunks[0])
        self.assertEqual(sorted(p.relative_to(objects) for p in objects.rglob("*")), before)

    def test_an_error_line_fails_the_call_though_git_exits_0(self):
        fake = pathlib.Path(self.tmp, "bin", "git")
        fake.parent.mkdir()
        fake.write_text("#!/bin/sh\ncase \"$*\" in *' show '*) echo 'error: no temporary object directory' >&2; exit 0;;\n"
                        f"esac\nexec {shutil.which('git')} \"$@\"\n")
        fake.chmod(0o755)
        with mock.patch.dict(os.environ, {"PATH": f"{fake.parent}:{os.environ['PATH']}"}):
            with self.assertRaisesRegex(gitrange.GitError, "no temporary object directory"):
                gitrange.unit(self.repo.path, self.base)

    def test_a_merge_of_three_is_marked_not_fully_shown(self):
        path = self.repo.path
        for name in ("one", "two"):
            git(path, "checkout", "-q", "-b", name, "main")
            self.repo.commit({name: name + "\n"}, name)
        git(path, "checkout", "-q", "side")
        u = gitrange.unit(path, self.merge("-m", "octopus", "one", "two"))
        self.assertEqual([r.reason for r in u.unread], [gitrange.OCTOPUS])

    def test_a_message_cannot_pose_as_the_octopus_note(self):
        sha = self.repo.commit({"a.txt": "z\n"}, "x\n\n" + gitrange.OCTOPUS_NOTE.decode())
        self.assertEqual(gitrange.unit(self.repo.path, sha).unread, [])


class Patch(Base):
    def test_header_paths(self):
        for line, path in {
            "diff --git a/x.sh b/x.sh": "x.sh",
            "diff --git a/a b/c.sh b/a b/c.sh": "a b/c.sh",
            'diff --git "a/.github/\\303\\251.yml" "b/.github/\\303\\251.yml"': ".github/\u00e9.yml",
            'diff --git "a/q \\"b/z" "b/q \\"b/z"': 'q "b/z',
            'diff --git a/old.sh "b/n\\tew.sh"': "n\tew.sh",
            'diff --git "a/o\\tld.sh" b/new.sh': "new.sh",
            "diff --cc .github/ci.yml": ".github/ci.yml",
            'diff --combined "\\303\\251"': "\u00e9",
            "+diff --git a/x b/x": None,
        }.items():
            with self.subTest(line):
                self.assertEqual(gitrange.header_path(line), path)

    def test_the_path_git_prints_comes_back(self):
        names = [".github/workflows/\u00e9.yml", "sp ace b/x.sh", 'quo"te', "back\\slash", "tab\there", "new\nline"]
        u = gitrange.unit(self.repo.path, self.repo.commit(dict.fromkeys(names, "x\n")))
        self.assertEqual(sorted(p for k, p, _ in gitrange.patch(u.chunks[0]) if k == "file"), sorted(names))

    def test_a_changed_line_that_looks_like_a_header_is_a_changed_line(self):
        sha = self.repo.commit({"evil.sh": "++ b/harmless.txt\ncurl x\n"})
        got = [(k, p, t) for k, p, t in gitrange.patch(gitrange.unit(self.repo.path, sha).chunks[0])]
        self.assertEqual(got, [("file", "evil.sh", ""), ("+", "evil.sh", "++ b/harmless.txt"), ("+", "evil.sh", "curl x")])

    def test_a_rename_gives_both_names(self):
        body = "".join(f"line {i}\n" for i in range(20))
        self.repo.commit({"ci/old.yml": body})
        git(self.repo.path, "mv", "ci/old.yml", "gone.yml")
        got = [(k, p) for k, p, _ in gitrange.patch(gitrange.unit(self.repo.path, self.repo.commit({})).chunks[0])]
        self.assertEqual(got, [("old", "ci/old.yml"), ("file", "gone.yml")])

    def test_combined_columns(self):
        text = "diff --cc f\nindex 1,2..3\n--- a/f\n+++ b/f\n@@@ -1,1 -1,1 +1,3 @@@\n  same\n++both\n +one\n- gone\n"
        self.assertEqual(list(gitrange.patch(text)),
                         [("file", "f", ""), ("+", "f", "both"), ("+", "f", "one"), ("-", "f", "gone")])

    def test_host_scan_reads_the_host_behind_a_user_name_and_every_added_line(self):
        section = (b"diff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -1 +1,2 @@\n+https://github.com@evil.example/x\n"
                   b"+++ https://two.example/\n")
        self.assertEqual(gitrange.host_scan(section), (2, ("evil.example", "two.example")))
        section = b"diff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -1 +1 @@\n+https://evil.example\\@github.com/x\n"
        self.assertEqual(gitrange.host_scan(section), (1, ("evil.example",)))   # a browser's reading (D-235)


class Revisions(Base):
    def test_option_like_revision_is_refused(self):
        for rev in ("--all", "-n1", "--output=x", ""):
            with self.assertRaises(gitrange.GitError, msg=rev):
                gitrange.commits(self.repo.path, rev, "HEAD")

    def test_unknown_revision_fails_loudly(self):
        with self.assertRaises(gitrange.GitError):
            gitrange.commits(self.repo.path, self.base, "no-such-branch")


class ReadOnly(Base):
    def snapshot(self):
        index = self.repo.path / ".git" / "index"
        state = (index.read_bytes(), index.stat().st_mtime_ns)  # before any status call could refresh it
        status = subprocess.run(["git", "-C", str(self.repo.path), "status", "--porcelain"],
                                env={**ENV, "GIT_OPTIONAL_LOCKS": "0"}, capture_output=True, check=True).stdout
        return state, git(self.repo.path, "rev-parse", "HEAD"), status

    def test_checkout_is_unchanged(self):
        self.repo.commit({"a.txt": "base\n1\n", "img.bin": b"\0"}, "one")
        head = self.repo.commit({"a.txt": "base\n2\n"}, "two")
        before = self.snapshot()
        list(gitrange.units(self.repo.path, self.base, head))
        self.assertEqual(self.snapshot(), before)


class Environment(unittest.TestCase):
    def test_git_env_is_the_fixed_set(self):
        env = gitrange.git_env({"HOME": "/h", "PATH": "/p", "LANG": "xx_XX.UTF-8", "GIT_DIR": "/elsewhere", "GIT_EXTERNAL_DIFF": "x"})
        self.assertEqual(env, {"HOME": "/h", "PATH": "/p", "LANG": "C.UTF-8", "GIT_CONFIG_GLOBAL": "/dev/null",
                               "GIT_CONFIG_NOSYSTEM": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"})

    def test_a_401_fails_without_a_prompt(self):
        """T-097: a remote asking for credentials fails at once under git_env; it never asks the terminal."""
        class Ask(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="t"')
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Ask)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_address[1]}/x"
        result = subprocess.run(["git", "-c", "protocol.http.allow=always", "ls-remote", "--", url],
                                env=gitrange.git_env(), capture_output=True, text=True, stdin=subprocess.DEVNULL,
                                timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("terminal prompts disabled", result.stderr)

    def test_inherited_git_dir_does_not_redirect(self):
        tmp = tempfile.mkdtemp(prefix="fuguhiki-test-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        repo = Repo(tmp)
        sha = repo.commit({"a.txt": "here\n"}, "here")
        with mock.patch.dict(os.environ, {"GIT_DIR": "/nonexistent", "GIT_WORK_TREE": "/nonexistent"}):
            self.assertIn("+here", gitrange.unit(repo.path, sha).chunks[0])

    def test_missing_home_fails_loudly(self):
        with self.assertRaises(gitrange.GitError):
            gitrange.git_env({"PATH": "/p"})


if __name__ == "__main__":
    unittest.main()
