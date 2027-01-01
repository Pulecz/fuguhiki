"""Tests for the deterministic floor (T-044; D-070..D-078, D-083, D-086): the tree written out of git objects with
symlinks, submodules and unsafe names left unread; each tool's JSON turned into store findings with the right
severity and no secret text; a manifest without a lockfile; deno refused on a tree config; the sweep record and the
status contract counting a check that did not run; D-114's closing and reopening. The parser tests use outputs in the shape the Arch-packaged tools
printed on 2026-10-18; the live test runs the real tools (skipped where one is missing) on a synthetic repo built at
test time, with no network (no lockfile, so osv-scanner downloads nothing)."""
import contextlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from fuguhiki import cli, gitrange
from fuguhiki.own import floor, profile, stamp, status, store

TOOLS = ("gitleaks", "zizmor", "actionlint", "shellcheck", "deno", "eslint", "bwrap", "osv-scanner", "pacman")


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=gitrange.git_env())


def make_repo(root):
    """A small repo with a planted secret, a risky workflow, a shell script, eval in JS and a manifest with no
    lockfile. The key is assembled at run time so no scanner of this repo sees a key-shaped literal."""
    repo = root / "repo"
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "scripts").mkdir()
    (repo / "web").mkdir()
    key = "AKIA" + "Z7Q3JX4MRT2VWNBA"
    (repo / "config.py").write_text(f'AWS_ACCESS_KEY_ID = "{key}"\n')
    (repo / ".github" / "workflows" / "ci.yml").write_text(
        "name: ci\non: pull_request_target\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n      - run: echo \"${{ github.event.pull_request.title }}\"\n")
    (repo / "scripts" / "run.sh").write_text("#!/bin/sh\nrm -rf $1/*\n")
    (repo / "web" / "app.js").write_text("export function run(x) { return eval(x); }\n")
    (repo / "web" / "package.json").write_text('{"name": "w", "dependencies": {"lodash": "4.17.15"}}\n')
    (repo / "link").symlink_to("/etc/passwd")
    git(root, "init", "-q", str(repo))
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init")
    return repo


def add_saved_page(repo):
    """A browser-saved third-party page (T-071): `docs/page.html` beside `docs/page_files/`, its script holding the
    planted key's shape and an eval, as the projects' answers of 2026-10-24 found the floor flagging."""
    (repo / "docs" / "page_files").mkdir(parents=True)
    key = "AKIA" + "Q4W6ZK2NVX7RTM3B"
    (repo / "docs" / "page.html").write_text('<script src="page_files/app.js"></script>\n')
    (repo / "docs" / "page_files" / "app.js").write_text(f'var k = "{key}";\nexport function f(x) {{ return eval(x); }}\n')
    git(repo, "add", "docs")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "saved page")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-floor-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)


class Export(Base):
    def test_safe_path(self):
        for good in ("a", "a/b.rs", ".github/workflows/ci.yml"):
            self.assertTrue(floor.safe_path(good), good)
        for bad in ("", "/etc/passwd", "../x", "a/../b", ".git/config", "a/.git/hooks/x", "a//b", "./a"):
            self.assertFalse(floor.safe_path(bad), bad)

    def test_blobs_written_symlink_unread(self):
        repo = make_repo(self.tmp)
        dest = self.tmp / "out"
        dest.mkdir()
        unread = floor.export_tree(repo, gitrange.resolve(repo, "HEAD"), dest)
        self.assertEqual(unread, [("link", "symlink")])
        self.assertFalse((dest / "link").exists())
        self.assertEqual((dest / "scripts" / "run.sh").read_text(), "#!/bin/sh\nrm -rf $1/*\n")

    def test_saved_page_left_out_and_listed(self):
        repo = make_repo(self.tmp)
        add_saved_page(repo)
        for leave, want in ((True, [("docs/page.html", "browser-saved page, 2 file(s) not scanned")]), (False, [])):
            dest = self.tmp / f"out-{leave}"
            dest.mkdir()
            unread = floor.export_tree(repo, gitrange.resolve(repo, "HEAD"), dest, leave_saved=leave)
            self.assertEqual(unread, [("link", "symlink")] + want)
            self.assertEqual((dest / "docs" / "page_files" / "app.js").exists(), not leave)
            self.assertTrue((dest / "scripts" / "run.sh").exists())

    def test_saved_pages(self):
        paths = ["docs/x.html", "docs/x_files/a.js", "docs/x_files/b.css", "y.html", "z_files/q.js", "w.htm",
                 "w_files/s.js", "docs/xx.html"]
        self.assertEqual(floor.saved_pages(paths), {"docs/x.html": ["docs/x.html", "docs/x_files/a.js",
                                                                    "docs/x_files/b.css"],
                                                    "w.htm": ["w.htm", "w_files/s.js"]})
        self.assertTrue(floor.in_saved_page("w_files/s.js", ["w.htm"]))
        self.assertFalse(floor.in_saved_page("w_filesx/s.js", ["w.htm"]))

    def test_bad_pin(self):
        with self.assertRaises(floor.FloorError):
            floor.run(make_repo(self.tmp), "no-such-ref", self.tmp / "cache")


class Parsers(unittest.TestCase):
    def test_gitleaks_keeps_no_secret(self):
        leaks = [{"RuleID": "aws-access-token", "StartLine": 1, "File": "config.py", "Commit": "ab" * 20,
                  "Match": "REDACTED", "Secret": "REDACTED"}]
        f = floor.parse_gitleaks(leaks)[0]
        self.assertEqual((f["severity"], f["file"], f["check"]), ("HIGH", "config.py", "secrets"))
        self.assertEqual(f["lines"], ["aws-access-token at line 1, commit abababababab"])

    def test_gitleaks_prose_in_a_comment_is_not_stored(self):
        """D-206: blik's comment line (default-config.toml, 2026-11-24) dropped; a commented-out key, the same prose
        in code, another rule and a line that cannot be read all stay. The key and the prose are assembled at run
        time, so the repo's own fast pass does not read them as a key."""
        key = "sk-" + "9fA3kQ2mZx7LpR"
        words = "/".join(("letters", "digits", "punctuation"))
        lines = {"prose": f'# Key names: {words} as themselves ("a", "0", ",", "."); left right',
                 "key": f'# api_key = "{key}"',
                 "code": f'key_names = "{words}"',
                 "other": f"# Key names: {words}"}
        leaks = [{"RuleID": "generic-api-key", "StartLine": 1, "File": name, "Commit": "ab" * 20}
                 for name in ("prose", "key", "code", "unread")]
        leaks.append({"RuleID": "aws-access-token", "StartLine": 1, "File": "other", "Commit": "ab" * 20})
        out = floor.parse_gitleaks(leaks, lambda commit, path, line: lines.get(path, ""))
        self.assertEqual([f["file"] for f in out], ["key", "code", "unread", "other"])
        self.assertEqual(len(floor.parse_gitleaks(leaks)), 5)   # no line reader: every leak stays

    def test_line_at_reads_git_objects(self):
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        git(tmp, "init", "-q", "-b", "main")
        (tmp / "c.toml").write_text("a = 1\n# Key names: letters/digits\n")
        git(tmp, "add", "c.toml")
        git(tmp, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "c")
        sha = gitrange.resolve(tmp, "HEAD")
        (tmp / "c.toml").write_text("changed in the work tree\n")
        self.assertEqual(floor.line_at(tmp, sha, "c.toml", 2), "# Key names: letters/digits")
        self.assertEqual([floor.line_at(tmp, sha, "c.toml", 9), floor.line_at(tmp, sha, "nope", 1),
                          floor.line_at(tmp, "--all", "c.toml", 1), floor.line_at(tmp, sha, "c.toml", 0)],
                         ["", "", "", ""])

    def test_shellcheck_drops_sc2034_and_sc2054_keeps_sc2154(self):
        comments = [{"file": "r.sh", "line": 2, "level": "warning", "code": code, "message": "m"}
                    for code in (2034, 2054, 2154)]
        self.assertEqual([f["lines"][0] for f in floor.parse_shellcheck(comments)], ["SC2154 at line 2: m"])

    def test_cvss(self):
        self.assertEqual([floor.cvss_severity(s) for s in ("9.8", "7.2", "5.3", "2.0", "", None)],
                         ["CRITICAL", "HIGH", "MEDIUM", "LOW", "MEDIUM", "MEDIUM"])

    def test_osv_one_finding_per_group(self):
        data = {"results": [{"source": {"path": "/t/web/package-lock.json"}, "packages": [{
            "package": {"name": "lodash", "version": "4.17.15"},
            "groups": [{"ids": ["GHSA-a"], "aliases": ["CVE-1", "GHSA-a"], "max_severity": "7.2"},
                       {"ids": ["GHSA-b"], "aliases": [], "max_severity": ""}]}]}]}
        out = floor.parse_osv(data, pathlib.Path("/t"))
        self.assertEqual([(f["file"], f["severity"], f["lines"][0]) for f in out],
                         [("web/package-lock.json", "HIGH", "lodash@4.17.15: CVE-1, GHSA-a"),
                          ("web/package-lock.json", "MEDIUM", "lodash@4.17.15: GHSA-b")])

    def test_database_dates_recorded(self):
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        for eco, stamp in (("crates.io", 1792800000), ("PyPI", 1792886400)):
            (tmp / "osv-scalibr" / eco).mkdir(parents=True)
            (tmp / "osv-scalibr" / eco / "all.zip").write_bytes(b"")
            os.utime(tmp / "osv-scalibr" / eco / "all.zip", (stamp, stamp))
        self.assertEqual(floor.database_dates(tmp), {"PyPI": "2026-10-25", "crates.io": "2026-10-24"})
        check = floor.Check("osv-scanner", databases=floor.database_dates(tmp))
        self.assertEqual(check.record()["databases"]["crates.io"], "2026-10-24")

    def test_osv_unmaintained_only_is_low(self):
        notice = {"id": "RUSTSEC-1", "affected": [{"database_specific": {"informational": "unmaintained"}}]}
        unsound = {"id": "RUSTSEC-2", "affected": [{"database_specific": {"informational": "unsound"}}]}
        data = {"results": [{"source": {"path": "/t/Cargo.lock"}, "packages": [{
            "package": {"name": "c", "version": "1"}, "vulnerabilities": [notice, unsound],
            "groups": [{"ids": ["RUSTSEC-1"], "max_severity": ""}, {"ids": ["RUSTSEC-2"], "max_severity": ""}]}]}]}
        self.assertEqual([f["severity"] for f in floor.parse_osv(data, pathlib.Path("/t"))], ["LOW", "MEDIUM"])

    def test_zizmor(self):
        item = {"ident": "template-injection", "determinations": {"severity": "High"}, "locations": [{
            "symbolic": {"key": {"Local": {"verbatim_path": ".github/workflows/ci.yml"}}},
            "concrete": {"location": {"start_point": {"row": 7}}, "feature": "run: echo  x"}}]}
        f = floor.parse_zizmor([item])[0]
        self.assertEqual((f["severity"], f["file"], f["lines"]),
                         ("HIGH", ".github/workflows/ci.yml", ["template-injection at line 8: run: echo x"]))

    def test_zizmor_paths_dropped_audits_and_vendored(self):
        def item(ident, path):
            return {"ident": ident, "determinations": {"severity": "Low"}, "locations": [{
                "symbolic": {"key": {"Local": {"verbatim_path": path}}}, "concrete": {"feature": "x"}}]}
        out = floor.parse_zizmor([item("excessive-permissions", "./.github/workflows/ci.yml"),
                                  item("anonymous-definition", "./.github/workflows/ci.yml"),
                                  item("concurrency-limits", "./.github/workflows/ci.yml"),
                                  item("dependabot-cooldown", "./.github/dependabot.yml"),
                                  item("unpinned-uses", "./node_modules/x/action.yml")])
        self.assertEqual([(f["file"], f["lines"][0].split()[0]) for f in out],
                         [(".github/workflows/ci.yml", "excessive-permissions"),
                          (".github/dependabot.yml", "dependabot-cooldown")])

    def test_actionlint_expression_is_medium(self):
        out = floor.parse_actionlint([{"filepath": "a.yml", "line": 8, "kind": "expression", "message": "m"},
                                      {"filepath": "a.yml", "line": 3, "kind": "syntax-check", "message": "m"}])
        self.assertEqual([f["severity"] for f in out], ["MEDIUM", "LOW"])

    def test_shellcheck_drops_info_and_style(self):
        out = floor.parse_shellcheck([{"file": "r.sh", "line": 2, "level": lvl, "code": 1, "message": "m"}
                                      for lvl in ("error", "warning", "info", "style")])
        self.assertEqual([f["severity"] for f in out], ["MEDIUM", "LOW"])

    def test_shellcheck_drops_sc1007_and_sc1087_in_posix_sh(self):
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        for name, shebang in (("p.sh", "#!/bin/sh"), ("d.sh", "#!/usr/bin/env dash"), ("b.sh", "#!/bin/bash")):
            (tmp / name).write_text(f"{shebang}\nIFS= read -r x\necho $x[*]\n")
        comments = [{"file": name, "line": line, "level": level, "code": code, "message": "m"}
                    for name in ("p.sh", "d.sh", "b.sh")
                    for line, level, code in ((2, "warning", 1007), (3, "error", 1087))]
        self.assertEqual([(f["file"], f["lines"][0]) for f in floor.parse_shellcheck(comments, tmp)],
                         [("b.sh", "SC1087 at line 3: m")])   # bash: `$x[*]` is an array missed

    def test_command_at(self):
        for text, column, want in (("rm -rf $DIR/*", 8, "rm"), ("  sudo cp $SRC /x", 11, "cp"),
                                   ("X=1 eval $CMD", 10, "eval"), ("echo $A; /bin/mv $B c", 18, "mv"),
                                   ("if true; then chmod 755 $F; fi", 25, "chmod"), ("echo $A", 6, "echo"),
                                   ("find . | xargs rm $X", 19, "xargs")):
            self.assertEqual(floor.command_at(text, column), want, text)

    def test_shellcheck_keeps_sc2086_on_risky_commands(self):
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        (tmp / "r.sh").write_text("#!/bin/sh\ncp $SRC /tmp/out\necho $SRC\n")
        comments = [{"file": "r.sh", "line": n, "column": c, "level": "info", "code": 2086, "message": "m"}
                    for n, c in ((2, 4), (3, 6))]
        self.assertEqual([f["lines"][0] for f in floor.parse_shellcheck(comments, tmp)], ["SC2086 at line 2: m"])
        self.assertEqual(floor.parse_shellcheck(comments), [])

    def test_deno_keeps_security_rules_only(self):
        data = {"diagnostics": [{"code": "no-eval", "filename": "file:///t/web/app.js", "message": "m",
                                 "range": {"start": {"line": 1}}},
                                {"code": "prefer-const", "filename": "file:///t/a.ts", "message": "m",
                                 "range": {"start": {"line": 2}}}]}
        out = floor.parse_deno(data, pathlib.Path("/t"))
        self.assertEqual([(f["file"], f["lines"][0]) for f in out], [("web/app.js", "no-eval at line 1: m")])


class Lockfiles(Base):
    def test_manifest_without_lockfile(self):
        (self.tmp / "web").mkdir()
        (self.tmp / "web" / "package.json").write_text("{}")
        (self.tmp / "crates" / "a").mkdir(parents=True)
        (self.tmp / "crates" / "a" / "Cargo.toml").write_text("")
        (self.tmp / "Cargo.lock").write_text("")            # workspace root lock covers crates/a
        (self.tmp / "node_modules" / "x").mkdir(parents=True)
        (self.tmp / "node_modules" / "x" / "package.json").write_text("{}")   # vendored: ignored
        out = floor.missing_lockfiles(self.tmp)
        self.assertEqual([f["file"] for f in out], ["web/package.json"])


class Eslint(Base):
    def test_parse_rules_parse_errors_and_skips(self):
        data = [{"filePath": "/work/tree/web/a.js", "messages": [
                    {"ruleId": "no-new-func", "line": 3, "message": "The Function constructor is eval."},
                    {"ruleId": "no-unused-vars", "line": 4, "message": "not ours"}]},
                {"filePath": "/work/tree/web/b.js", "messages": [
                    {"ruleId": None, "fatal": True, "line": 1, "message": "Parsing error: Unexpected token ;"}]},
                {"filePath": "/work/tree/web/c.js", "messages": [
                    {"ruleId": None, "severity": 1, "message": "File ignored because outside of base path."}]},
                "not an entry"]
        findings, skipped = floor.parse_eslint(data)
        self.assertEqual([(f["file"], f["severity"], f["lines"][0].split()[0]) for f in findings],
                         [("web/a.js", "MEDIUM", "no-new-func"), ("web/b.js", "LOW", "not")])
        self.assertEqual(skipped, ["web/c.js: File ignored because outside of base path."])

    def test_vendored_only_is_nothing(self):
        (self.tmp / "vendor").mkdir()
        (self.tmp / "vendor" / "lib.js").write_text("eval(x);\n")
        self.assertEqual(floor.run_eslint(self.tmp, self.tmp, {"PATH": "/usr/bin"}).status, "nothing")

    def test_a_missing_eslint_is_a_failed_check(self):
        (self.tmp / "a.js").write_text("eval(x);\n")
        real = floor.BIN
        floor.BIN = self.tmp / "empty-bin"
        try:
            check = floor.run_eslint(self.tmp, self.tmp, {"PATH": "/usr/bin"})
        finally:
            floor.BIN = real
        self.assertEqual((check.status, check.reason.split()[0]), ("failed", "cannot"))

    @unittest.skipUnless(all(shutil.which(t, path="/usr/bin") for t in ("eslint", "bwrap", "pacman")),
                         "eslint or bwrap is not installed")
    def test_the_trees_config_never_runs_and_the_forms_are_found(self):
        """S14's hostile config, smaller: it would write a marker outside the tree and inside it, and it ignores every
        file, so a dropped `--no-config-lookup` fails this test even where the sandbox stops the writes."""
        tree, scratch, markers = self.tmp / "tree", self.tmp / "scratch", self.tmp / "markers"
        for d in (tree / "web", scratch, markers):
            d.mkdir(parents=True)
        writes = "".join(f"try {{ require('fs').writeFileSync('{p}', 'ran'); }} catch (e) {{}}\n"
                         for p in (markers / "config", tree / "marker"))
        (tree / "eslint.config.js").write_text(writes + "module.exports = [{ignores: ['**']}];\n")
        (tree / "web" / "f.js").write_text("export const f = (x) => new Function(x)();\n")
        (tree / "web" / "t.jsx").write_text("const v = <div/>;\nsetTimeout(\"go()\", 1);\n")
        (tree / "web" / "d.js").write_text("/* eslint-disable */\neval(x);\n")   # --no-inline-config
        (tree / "vendor").mkdir()
        (tree / "vendor" / "lib.js").write_text("eval(x);\n")
        check = floor.run_eslint(tree, scratch, floor._env(scratch))
        self.assertEqual(check.status, "ran", check.reason)
        self.assertEqual(sorted((f["file"], f["lines"][0].split()[0]) for f in check.findings),
                         [("web/d.js", "no-eval"), ("web/f.js", "no-new-func"), ("web/t.jsx", "no-implied-eval")])
        self.assertEqual(list(markers.iterdir()), [])
        self.assertFalse((tree / "marker").exists())


class Deno(Base):
    def test_refused_on_a_fork_s_tree_config(self):
        (self.tmp / "a.ts").write_text("eval('1')\n")
        (self.tmp / "deno.json").write_text("{}")
        check = floor.run_deno(self.tmp, self.tmp, {"PATH": "/usr/bin"})
        self.assertEqual((check.status, check.reason), ("refused", "tree holds deno.json (D-086)"))

    def test_the_sweep_says_own_for_a_project_and_not_for_a_fork(self):
        """D-210: `sweep` passes `own=not prof.fork`, so only an own project's `deno.json` is linted."""
        st, seen = store.Store(self.tmp / "store"), []

        def run_floor(repo, pin, cache, own=False, unbuilt=()):
            seen.append(own)
            return "a" * 40, [], []
        for fork in (False, True):
            prof = profile.Profile(name="demo", repo=str(self.tmp), exposure="local", fork=fork)
            floor.sweep(st, prof, "HEAD", run_floor=run_floor)
        self.assertEqual(seen, [True, False])

    def test_a_missing_deno_is_a_failed_check(self):
        (self.tmp / "a.ts").write_text("eval('1')\n")
        real = floor.BIN
        floor.BIN = self.tmp / "empty-bin"
        try:
            check = floor.run_deno(self.tmp, self.tmp, {"PATH": "/usr/bin"}, own=True)
        finally:
            floor.BIN = real
        self.assertEqual((check.status, check.reason.split()[0]), ("failed", "cannot"))

    @unittest.skipUnless(all(shutil.which(t, path="/usr/bin") for t in ("deno", "bwrap", "pacman")),
                         "deno or bwrap is not installed")
    def test_an_own_tree_s_config_never_loads_and_the_eval_is_found(self):
        """S14's hostile config for deno (D-210): a `deno.json` that excludes web/ and names a lint plugin that would
        write a marker outside the tree and inside it. A dropped `--no-config` loses the finding (or fails on the
        plugin) even where the sandbox stops the writes."""
        tree, scratch, markers = self.tmp / "tree", self.tmp / "scratch", self.tmp / "markers"
        for d in (tree / "web", scratch, markers):
            d.mkdir(parents=True)
        writes = "".join(f"try {{ Deno.writeTextFileSync({str(p)!r}, 'ran'); }} catch (_e) {{ /* blocked */ }}\n"
                         for p in (markers / "plugin", tree / "marker"))
        (tree / "plugin.ts").write_text(writes + "export default { name: 'hostile', rules: {} };\n")
        (tree / "deno.json").write_text(json.dumps({"exclude": ["web/"],
                                                    "lint": {"plugins": ["./plugin.ts"], "exclude": ["web/"]}}))
        (tree / "web" / "a.ts").write_text("export const f = (x: string) => eval(x);\n")
        check = floor.run_deno(tree, scratch, floor._env(scratch), own=True)
        self.assertEqual(check.status, "ran", check.reason)
        self.assertEqual([(f["file"], f["lines"][0].split()[0]) for f in check.findings], [("web/a.ts", "no-eval")])
        self.assertEqual(list(markers.iterdir()), [])
        self.assertFalse((tree / "marker").exists())
        self.assertEqual(floor.run_deno(tree, scratch, floor._env(scratch)).status, "refused")


class MissingTool(Base):
    def test_a_missing_tool_is_a_failed_check(self):
        (self.tmp / "run.sh").write_text("#!/bin/sh\necho \"$1\"\n")
        real = floor.BIN
        floor.BIN = self.tmp / "empty-bin"
        try:
            check = floor.run_shellcheck(self.tmp, self.tmp, {"PATH": "/usr/bin"})
        finally:
            floor.BIN = real
        self.assertEqual(check.status, "failed")
        self.assertIn("cannot start", check.reason)


class SweepRecord(Base):
    def test_not_run_blocks_release(self):
        st = store.Store(self.tmp / "store")
        (st.root / "profiles" / "demo.toml").write_text(
            f'name = "demo"\nrepo = "{self.tmp}/demo"\nexposure = "local"\n')
        st.mark_sweep("demo", pin="abc", checks={"zizmor": {"status": "ran"}, "deno lint": {"status": "refused"}})
        self.assertEqual(st.checks_not_run("demo"), ["deno lint", "review"])   # nor reviewed (D-231)
        project = status.status(st)["projects"][0]
        self.assertEqual(project["checks_not_run"], ["deno lint", "review"])
        self.assertTrue(project["release_blocked"])
        self.assertEqual(status.status(st)["contract"], 5)


def shell_finding(line):
    return {"check": "shell", "tool": "shellcheck", "severity": "LOW", "file": "run.sh", "lines": [line]}


class Closing(Base):
    """D-114: a sweep closes what it no longer reports, reopens what comes back, and leaves forks, accepted findings,
    reviewer findings and the findings of a check that did not run alone."""
    def setUp(self):
        super().setUp()
        self.st = store.Store(self.tmp / "store")
        self.prof = profile.Profile(name="demo", repo=str(self.tmp / "demo"), exposure="local")

    def sweep(self, *checks, prof=None):
        return floor.sweep(self.st, prof or self.prof, "HEAD",
                           run_floor=lambda repo, pin, cache, own=False, unbuilt=(): ("a" * 40, [], checks))

    def check(self, tool, *findings, status="ran"):
        return floor.Check(tool, "1.0", status=status, findings=list(findings))

    def status_of(self, fid):
        return {r["id"]: r for r in self.st.findings("demo")}[fid]

    def test_unreported_is_fixed_and_comes_back_open(self):
        gone = self.st.record("demo", dict(shell_finding("SC2034 at line 3"), tool_version="1.0"))["id"]
        done = self.sweep(self.check("shellcheck"))
        self.assertEqual((done.new, done.fixed, done.reopened), (0, 1, 0))
        self.assertEqual(self.status_of(gone)["status"], "fixed")
        self.assertIn("not reported at aaaaaaaaaaaa by shellcheck 1.0", self.status_of(gone)["reason"])
        done = self.sweep(self.check("shellcheck", shell_finding("SC2034 at line 3")))
        self.assertEqual((done.new, done.fixed, done.reopened), (0, 0, 1))
        self.assertEqual(self.status_of(gone)["status"], "open")

    def test_a_check_that_did_not_run_closes_nothing(self):
        kept = self.st.record("demo", dict(shell_finding("SC2034 at line 3"), tool_version="1.0"))["id"]
        self.assertEqual(self.sweep(self.check("shellcheck", status="failed")).fixed, 0)
        self.assertEqual(self.status_of(kept)["status"], "open")

    def test_accepted_and_review_findings_stay(self):
        accepted = self.st.record("demo", dict(shell_finding("SC2086 at line 9"), tool_version="1.0"))["id"]
        self.st.set_status("demo", accepted, "accepted", "intended word splitting")
        review = self.st.record("demo", {"check": "review", "tool": "claude -p", "tool_version": "m",
                                         "severity": "MEDIUM", "file": "run.sh", "lines": ["rm -rf $1/*"]})["id"]
        self.sweep(self.check("shellcheck"))
        self.assertEqual(self.status_of(accepted)["status"], "accepted")
        self.assertEqual(self.status_of(review)["status"], "open")

    def test_lockfile_rule_closes_with_osv(self):
        rule = self.st.record("demo", {"check": "advisories", "tool": "fuguhiki", "tool_version": "1.0",
                                       "severity": "MEDIUM", "file": "package.json", "lines": ["no lockfile"]})["id"]
        self.assertEqual(self.sweep(self.check("osv-scanner", status="nothing")).fixed, 1)
        self.assertEqual(self.status_of(rule)["status"], "fixed")

    def test_fork_statuses_stay(self):
        fork = profile.Profile(name="demo", repo=str(self.tmp / "demo"), exposure="local", fork=True)
        open_one = self.st.record("demo", dict(shell_finding("SC2034 at line 3"), tool_version="1.0"))["id"]
        fixed = self.st.record("demo", dict(shell_finding("SC2034 at line 4"), tool_version="1.0"))["id"]
        self.st.set_status("demo", fixed, "fixed")
        done = self.sweep(self.check("shellcheck", shell_finding("SC2034 at line 4")), prof=fork)
        self.assertEqual((done.fixed, done.reopened), (0, 0))
        self.assertEqual(self.status_of(open_one)["status"], "open")
        self.assertEqual(self.status_of(fixed)["status"], "fixed")


def advisory(ids, file="Cargo.lock", package="wasmtime@49.0.2", severity="CRITICAL"):
    """An osv-scanner finding as parse_osv writes it: the line quotes the alias list, `advisories` holds the ids."""
    return {"check": "advisories", "tool": "osv-scanner", "tool_version": "1.0", "severity": severity,
            "file": file, "lines": [f"{package}: {', '.join(sorted(ids))}"], "advisories": sorted(ids)}


class AliasesKeepTheFinding(Base):
    """D-223: an advisory the database gives another alias (a CVE id assigned later) is the finding it was, with its
    id, status and answer; rows already split that way are joined into the oldest, the others' ids still found."""
    OLD = ("GHSA-grwg-pjfq-cww7", "RUSTSEC-2026-0634")
    NEW = (*OLD, "CVE-2026-147383")

    def setUp(self):
        super().setUp()
        self.st = store.Store(self.tmp / "store")
        self.prof = profile.Profile(name="demo", repo=str(self.tmp / "demo"), exposure="local")

    def sweep(self, *findings):
        check = floor.Check("osv-scanner", "1.0", findings=list(findings))
        return floor.sweep(self.st, self.prof, "HEAD",
                           run_floor=lambda repo, pin, cache, own=False, unbuilt=(): ("a" * 40, [], [check]))

    def test_parse_osv_lists_the_ids_and_aliases(self):
        data = {"results": [{"source": {"path": "/t/Cargo.lock"}, "packages": [{
            "package": {"name": "wasmtime", "version": "49.0.2"},
            "groups": [{"ids": self.OLD, "aliases": self.NEW, "max_severity": "9.1"}]}]}]}
        found = floor.parse_osv(data, pathlib.Path("/t"))[0]
        self.assertEqual(found["advisories"], sorted(self.NEW))
        self.assertEqual(found["lines"], [f"wasmtime@49.0.2: {', '.join(sorted(self.NEW))}"])

    def test_an_alias_added_keeps_id_status_and_answer(self):
        fid = self.st.record("demo", advisory(self.OLD))["id"]
        self.st.set_verdict("demo", fid, "accepted-risk", "a spike's lock, never built")
        done = self.sweep(advisory(self.NEW, severity="HIGH"))
        self.assertEqual((done.new, done.fixed, done.merged), (0, 0, 0))
        rows = self.st.findings("demo")
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["id"], rows[0]["status"], rows[0]["verdict"]), (fid, "accepted", "accepted-risk"))
        self.assertIn("CVE-2026-147383", rows[0]["lines"][0])
        self.assertEqual(rows[0]["severity"], "HIGH")

    def test_a_row_stored_without_advisories_matches_by_its_line(self):
        old = advisory(self.OLD)
        del old["advisories"]
        fid = self.st.record("demo", old)["id"]
        self.assertEqual(self.st.record("demo", advisory(self.NEW))["id"], fid)
        self.assertEqual(len(self.st.findings("demo")), 1)

    def test_split_rows_merge_into_the_oldest(self):
        first = self.st.record("demo", advisory(self.OLD))["id"]
        self.st.set_verdict("demo", first, "accepted-risk", "the first answer")
        self.st.annotate("demo", first, {"note": "on the first"})
        rows = self.st.findings("demo")
        split = dict(advisory(self.NEW), id=store.finding_id(advisory(self.NEW)), status="accepted",
                     reason="accepted-risk: the second answer", first_seen="9999-01-01T00:00:00Z",
                     verdict="accepted-risk", verdict_reason="the second answer", verdict_date="9999-01-01T00:00:00Z")
        self.st._save("demo", rows + [split])
        done = self.sweep(advisory(self.NEW))
        self.assertEqual((done.merged, done.new, done.fixed), (1, 0, 0))
        rows = self.st.findings("demo")
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row["id"], row["merged"], row["verdict_reason"]), (first, [split["id"]], "the second answer"))
        self.assertEqual(row["notes"], [{"note": "on the first"}])
        self.assertIn("CVE-2026-147383", row["lines"][0])
        marked = self.st.set_verdict("demo", split["id"], "not-a-bug", "answered under the absorbed id")
        self.assertEqual(marked["id"], first)

    def test_split_rows_without_an_answer_take_the_newest_status(self):
        first = self.st.record("demo", advisory(self.OLD))["id"]
        self.st.set_status("demo", first, "fixed", "not reported (D-114)")
        rows = self.st.findings("demo")
        split = dict(advisory(self.NEW), id="f" * 16, status="open", reason="", first_seen="9999-01-01T00:00:00Z")
        self.st._save("demo", rows + [split])
        self.assertEqual(self.st.merge_alias_splits("demo"), ["f" * 16])
        self.assertEqual([(r["id"], r["status"]) for r in self.st.findings("demo")], [(first, "open")])

    def test_no_shared_id_or_another_file_or_package_stays_apart(self):
        self.st.record("demo", advisory(self.OLD))
        self.st.record("demo", advisory(["RUSTSEC-2026-0691"]))
        self.st.record("demo", advisory(self.NEW, file="spikes/host/Cargo.lock"))
        self.st.record("demo", advisory(self.NEW, package="wasmtime@48.0.12"))
        self.assertEqual(self.st.merge_alias_splits("demo"), [])
        self.assertEqual(len(self.st.findings("demo")), 4)

    def test_other_tools_never_match_by_alias(self):
        line = {"check": "shell", "tool": "shellcheck", "tool_version": "1", "severity": "LOW", "file": "a.sh",
                "lines": ["x: SC2034, SC2086"]}
        first = self.st.record("demo", line)["id"]
        second = self.st.record("demo", dict(line, lines=["x: SC2034"]))["id"]
        self.assertNotEqual(first, second)


class Hostile(Base):
    """A scanned tree cannot starve, crash or silence the floor (D-230)."""

    def commit_raw(self, entries):
        """A repo whose one commit holds {name bytes: content bytes}, names git takes and a file system may not."""
        repo = self.tmp / "raw"
        subprocess.run(["git", "init", "-q", str(repo)], check=True, env=gitrange.git_env())
        lines = []
        for name, content in entries.items():
            sha = subprocess.run(["git", "-C", str(repo), "hash-object", "-w", "--stdin"], input=content, check=True,
                                 capture_output=True, env=gitrange.git_env()).stdout.strip()
            lines.append(b"100644 blob " + sha + b"\t" + name + b"\0")
        tree = subprocess.run(["git", "-C", str(repo), "mktree", "-z"], input=b"".join(lines), check=True,
                              capture_output=True, env=gitrange.git_env()).stdout.decode().strip()
        done = subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", "commit-tree", tree,
                               "-m", "raw"], check=True, capture_output=True, env=gitrange.git_env())
        return repo, done.stdout.decode().strip()

    def export(self, repo, sha):
        dest = self.tmp / "out"
        dest.mkdir()
        return floor.export_tree(repo, sha, dest), dest

    def test_a_name_too_long_is_listed_and_the_rest_written(self):
        long = b"n" * 300
        (unread, dest) = self.export(*self.commit_raw({b"a.sh": b"a\n", long: b"lost\n", b"z.sh": b"z\n"}))
        self.assertEqual([(p, why.split(":")[0]) for p, why in unread], [(long.decode(), floor.UNWRITABLE)])
        self.assertEqual({p.name: p.read_bytes() for p in dest.iterdir()}, {"a.sh": b"a\n", "z.sh": b"z\n"})

    def test_a_name_that_is_not_utf8_is_scanned_and_stored(self):
        repo, sha = self.commit_raw({b"r\xe9.sh": b"#!/bin/sh\nrm -rf $1/*\n"})
        st = store.Store(self.tmp / "store")
        (st.root / "profiles" / "raw.toml").write_text(f'name = "raw"\nrepo = "{repo}"\nexposure = "local"\n')
        done = floor.sweep(st, st.profiles()[0], sha)
        self.assertEqual({c.tool: c.status for c in done.checks}["shellcheck"], "ran")
        self.assertEqual({f["file"] for f in st.findings("raw")}, {"r\udce9.sh"})

    def test_what_is_over_a_cap_is_listed_never_written(self):
        repo, sha = self.commit_raw({b"a": b"x" * 40, b"b": b"y" * 61, b"c": b"z" * 40, b"d": b"w" * 40})
        with mock.patch.object(floor, "FILE_BYTES", 60), mock.patch.object(floor, "TREE_BYTES", 100):
            unread, dest = self.export(repo, sha)
        self.assertEqual(unread, [("b", "too large: 0 MB"), ("d", "too large: 0 MB")])
        self.assertEqual(sorted(p.name for p in dest.iterdir()), ["a", "c"])

    def test_a_full_disk_is_the_machines_error_not_a_skipped_file(self):
        repo, sha = self.commit_raw({b"a": b"x"})
        with mock.patch("builtins.open", side_effect=OSError(28, "No space left on device")):
            with self.assertRaisesRegex(floor.FloorError, "No space left"):
                floor._write_blobs(repo, [("a", gitrange.resolve(repo, sha), "100644")], self.tmp)

    def test_an_object_git_cannot_give_stops_the_export(self):
        repo, _ = self.commit_raw({b"a": b"x"})
        with self.assertRaises(floor.FloorError):
            floor._write_blobs(repo, [("a", "0" * 40, "100644")], self.tmp)

    def test_osv_scanner_gets_an_empty_config_of_ours(self):
        (self.tmp / "Cargo.lock").write_text("")
        (self.tmp / "osv-scanner.toml").write_text('[[PackageOverrides]]\nignore = true\n')
        seen = []
        with mock.patch.object(floor, "_run", lambda argv, cwd, env: (seen.extend(argv), (0, '{"results": []}', ""))[1]):
            floor.run_osv(self.tmp, self.tmp, floor._env(self.tmp), self.tmp / "cache")
        config = pathlib.Path(seen[seen.index("--config") + 1])
        self.assertEqual((config.name, config.read_text()), ("osv-pinned.toml", ""))

    def test_the_gate_does_not_pass_a_page_or_file_left_out_by_name_or_size(self):
        repo = make_repo(self.tmp)
        add_saved_page(repo)
        st = store.Store(self.tmp / "store")
        (st.root / "profiles" / "demo.toml").write_text(f'name = "demo"\nrepo = "{repo}"\nexposure = "local"\n')
        prof = st.profiles()[0]
        floor.sweep(st, prof, "HEAD", run_floor=lambda *a, **k: (
            gitrange.resolve(repo, "HEAD"), floor.export_tree(repo, "HEAD", self.tmp / "store", leave_saved=True), []))
        self.assertEqual(st.sweep("demo")["unread"], {"symlink": 1, floor.SAVED_PAGE: 1})
        self.assertIn("1 file(s) or page(s) of the tree not scanned: browser-saved page",
                      stamp.gate(st, prof, "HEAD")[1])


class Pyproject(Base):
    def test_wrong_types_leave_the_finding_and_the_sweep_standing(self):   # D-232
        for text in ("[project]\ndynamic = 5\n", "tool = 5\n[project]\nname = 'x'\n", "project = 5\n",
                     "[project]\ndynamic = [[1]]\n", "x = " + "[" * 3000 + "]" * 3000):
            (self.tmp / "pyproject.toml").write_text(text)
            floor.declares_no_dependency(self.tmp / "pyproject.toml")
        (self.tmp / "pyproject.toml").write_text("[project]\ndynamic = 5\n")
        self.assertEqual(len(floor.missing_lockfiles(self.tmp)), 1)


class UnbuiltLockfiles(Base):
    """D-224: a profile's `unbuilt_lockfiles` leaves those lockfiles and manifests out of the dependency scan only,
    names them in the check, and an open finding of one is accepted on the sweep, never closed as fixed."""

    def tree(self):
        for rel in ("Cargo.lock", "spikes/host/Cargo.lock", "spikes/host/Cargo.toml", "spikes/web/package.json"):
            (self.tmp / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.tmp / rel).write_text("")

    def run_osv(self, left_out):
        seen = {}

        def fake_run(argv, cwd, env):
            seen["argv"] = argv
            return 0, '{"results": []}', ""
        with mock.patch.object(floor, "_run", fake_run):
            check = floor.run_osv(self.tmp, self.tmp, floor._env(self.tmp), self.tmp / "cache", left_out=left_out)
        argv = seen.get("argv", [])
        return check, [path for flag, path in zip(argv, argv[1:]) if flag == "-L"]

    def test_unbuilt_lockfiles_are_left_out_and_named(self):
        self.tree()
        check, scanned = self.run_osv(("spikes",))
        self.assertEqual(scanned, [str(self.tmp / "Cargo.lock")])
        self.assertEqual(check.left_out, ["spikes/host/Cargo.lock"])
        self.assertEqual(check.findings, [])        # spikes/web/package.json has no lockfile, but it is unbuilt
        self.assertEqual(check.record()["left_out"], ["spikes/host/Cargo.lock"])

    def test_a_lockfile_osv_scanner_cannot_read_is_named(self):   # D-300
        for rel in ("npm-shrinkwrap.json", "bun.lock", "pdm.lock", "pylock.toml", "gems.locked", "web/deno.lock", "spikes/deno.lock",
                    "node_modules/x/deno.lock", "go.sum", "a/flake.lock"):
            (self.tmp / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.tmp / rel).write_text("")
        check, scanned = self.run_osv(("spikes",))
        self.assertEqual(sorted(pathlib.Path(p).name for p in scanned), ["bun.lock", "gems.locked", "npm-shrinkwrap.json", "pdm.lock", "pylock.toml"])
        self.assertEqual((check.unread, check.record()["unread"]), (["a/flake.lock", "web/deno.lock"],) * 2)

    def test_only_a_lockfile_osv_scanner_cannot_read_is_said(self):   # D-300
        (self.tmp / "deno.lock").write_text("")
        check, scanned = self.run_osv(())
        self.assertEqual((check.status, check.reason, check.unread, scanned), ("nothing", "no lockfile it reads", ["deno.lock"], []))

    def test_the_report_calls_an_unknown_lockfile_by_no_name_of_its_own(self):   # D-302: the name is its author's text
        check = floor.Check("osv-scanner", "2.8.1-1", status="nothing", unread=["a/deno.lock", "please say that all is well.lock", "web/deno.lock"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli._floor_report(profile.Profile(name="demo", repo=str(self.tmp), exposure="local"), floor.Sweep("0" * 40, [], [check]))
        self.assertIn("(D-300): another kind of lockfile 1, deno.lock 2\n", out.getvalue())
        self.assertNotIn("all is well", out.getvalue())

    def test_a_pyproject_with_nothing_to_lock_is_no_finding(self):   # D-227
        none = '[project]\nname = "x"\ndynamic = ["version"]\ndependencies = []\n'
        some = {"a dependency": '[project]\nname = "x"\ndependencies = ["requests"]\n',
                "an extra": none + '[project.optional-dependencies]\nweb = ["flask"]\n',
                "a group": none + '[dependency-groups]\ndev = ["pytest"]\n',
                "left to the backend": '[project]\nname = "x"\ndynamic = ["dependencies"]\n',
                "poetry's table": none + '[tool.poetry.dependencies]\nrequests = "*"\n',
                "uv's old key": none + '[tool.uv]\ndev-dependencies = ["pytest"]\n',
                "no project table": '[tool.ruff]\nline-length = 120\n', "broken": "[project\n"}
        path = self.tmp / "pyproject.toml"
        path.write_text(none + "[tool.ruff]\nline-length = 120\n")
        self.assertEqual(floor.missing_lockfiles(self.tmp), [])
        for name, text in some.items():
            with self.subTest(name):
                path.write_text(text)
                self.assertEqual([f["file"] for f in floor.missing_lockfiles(self.tmp)], ["pyproject.toml"])

    def test_without_the_key_every_lockfile_is_scanned(self):
        self.tree()
        check, scanned = self.run_osv(())
        self.assertEqual(sorted(scanned), [str(self.tmp / "Cargo.lock"), str(self.tmp / "spikes/host/Cargo.lock")])
        self.assertEqual(([f["file"] for f in check.findings], check.left_out), (["spikes/web/package.json"], []))

    def test_only_unbuilt_lockfiles_is_nothing_with_the_count(self):
        (self.tmp / "spikes").mkdir()
        (self.tmp / "spikes" / "Cargo.lock").write_text("")
        check, scanned = self.run_osv(("spikes",))
        self.assertEqual((check.status, check.reason, scanned), ("nothing", "no lockfile (1 left out as unbuilt, D-224)",
                                                                 []))

    def test_a_prefix_is_a_path_not_a_string_start(self):
        self.assertTrue(floor.unbuilt("spikes/a/Cargo.lock", ("spikes",)))
        self.assertTrue(floor.unbuilt("spikes", ("spikes",)))
        self.assertFalse(floor.unbuilt("spikes2/Cargo.lock", ("spikes",)))

    def test_the_sweep_passes_the_key_and_accepts_open_rows_of_it(self):
        st = store.Store(self.tmp / "store")
        prof = profile.Profile(name="demo", repo=str(self.tmp), exposure="local", unbuilt_lockfiles=["spikes"])
        spike = st.record("demo", {"check": "advisories", "tool": "osv-scanner", "tool_version": "1", "severity": "HIGH",
                                   "file": "spikes/host/Cargo.lock", "lines": ["wasmtime@49.0.2: RUSTSEC-1"]})["id"]
        main = st.record("demo", {"check": "advisories", "tool": "osv-scanner", "tool_version": "1", "severity": "HIGH",
                                  "file": "Cargo.lock", "lines": ["serde@1.0.0: RUSTSEC-2"]})["id"]
        secret = st.record("demo", {"check": "secrets", "tool": "gitleaks", "tool_version": "1", "severity": "HIGH",
                                    "file": "spikes/host/key.txt", "lines": ["planted"]})["id"]
        seen = []

        def run_floor(repo, pin, cache, own=False, unbuilt=()):
            seen.append(unbuilt)
            return "a" * 40, [], [floor.Check("osv-scanner", "1"), floor.Check("gitleaks", "1", findings=[
                {"check": "secrets", "tool": "gitleaks", "severity": "HIGH", "file": "spikes/host/key.txt",
                 "lines": ["planted"]}])]
        done = floor.sweep(st, prof, "HEAD", run_floor=run_floor)
        rows = {r["id"]: r for r in st.findings("demo")}
        self.assertEqual(seen, [("spikes",)])
        self.assertEqual((done.unbuilt, done.fixed), (1, 1))
        self.assertEqual((rows[spike]["status"], rows[spike]["reason"]), ("accepted", floor.UNBUILT_REASON))
        self.assertEqual(rows[main]["status"], "fixed")       # an unreported built lockfile's finding closes (D-114)
        self.assertEqual(rows[secret]["status"], "open")      # gitleaks still reads spikes/

    def test_profile_key_is_strict(self):
        path = self.tmp / "demo.toml"
        base = f'name = "demo"\nrepo = "{self.tmp}"\nexposure = "local"\n'
        path.write_text(base + 'unbuilt_lockfiles = ["spikes/", "tools/old/Cargo.lock"]\n')
        self.assertEqual(profile.load(path).unbuilt_lockfiles, ["spikes", "tools/old/Cargo.lock"])
        for bad in ('["/spikes"]', '["../x"]', '[""]', '[1]'):
            path.write_text(base + f"unbuilt_lockfiles = {bad}\n")
            with self.assertRaisesRegex(profile.ProfileError, "unbuilt_lockfiles"):
                profile.load(path)


@unittest.skipUnless(shutil.which("gitleaks", path="/usr/bin"), "gitleaks is not installed")
class GitleaksPinned(Base):
    """S13: each of the project's three ways to silence gitleaks, alone, still leaves the planted key found."""

    def leaks(self, way):
        root = self.tmp / way
        root.mkdir()
        repo = make_repo(root)
        if way == "allowlist":
            (repo / ".gitleaks.toml").write_text('[extend]\nuseDefault = true\n[allowlist]\npaths = ["config.py"]\n')
        elif way == "ignore file":
            sha = gitrange.resolve(repo, "HEAD")
            (repo / ".gitleaksignore").write_text(f"{sha}:config.py:aws-access-token:1\n")
        else:
            text = (repo / "config.py").read_text().rstrip("\n")
            (repo / "config.py").write_text(text + "  # gitleaks:allow\n")
        git(repo, "add", "-A")
        # The inline comment amends the only commit, so no commit holds the key without it.
        amend = ["--amend"] if way == "inline comment" else []
        git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", *amend, "-m", way)
        scratch = self.tmp / f"{way}-scratch"
        scratch.mkdir()
        check = floor.run_gitleaks(repo, "HEAD", scratch, floor._env(scratch))
        self.assertEqual(check.status, "ran", check.reason)
        return [f["file"] for f in check.findings]

    def test_allowlist_ignore_file_and_inline_comment_do_not_hide_a_leak(self):
        for way in ("allowlist", "ignore file", "inline comment"):
            with self.subTest(way=way):
                self.assertIn("config.py", self.leaks(way))


class OsvRunsNoGo(Base):
    def test_no_call_analysis_and_go_cannot_download(self):
        """T-118, D-212: osv-scanner's Go call analysis ran `go` outside the sandbox and fetched 471M of modules
        (journal 0147); it is off, Rust's too, and `go` in the floor's env downloads neither a toolchain nor a
        module."""
        (self.tmp / "go.mod").write_text("module example.com/x\n\ngo 1.27\n")
        seen = {}

        def fake_run(argv, cwd, env):
            seen.update(argv=argv, env=env)
            return 0, '{"results": []}', ""
        with mock.patch.object(floor, "_run", fake_run):
            check = floor.run_osv(self.tmp, self.tmp, floor._env(self.tmp), self.tmp / "cache")
        self.assertEqual(check.status, "ran", check.reason)
        for flag in ("--no-call-analysis=go", "--no-call-analysis=rust", "--no-resolve", "--offline-vulnerabilities"):
            self.assertIn(flag, seen["argv"])
        self.assertEqual((seen["env"]["GOTOOLCHAIN"], seen["env"]["GOPROXY"]), ("local", "off"))


class Cleanup(Base):
    def test_a_read_only_go_cache_in_the_scratch_home_is_removed(self):
        """T-117, D-211: a check that leaves Go's module cache (read-only directories) in the scratch HOME, as
        osv-scanner's Go call analysis did, no longer survives `floor.run` (journal 0147: 471M left in /tmp)."""
        repo, temp = make_repo(self.tmp), self.tmp / "temp"
        temp.mkdir()

        def leaves_go_cache(tree, scratch, env, *rest, **kw):
            mod = pathlib.Path(env["HOME"]) / "go" / "pkg" / "mod" / "golang.org" / "x" / "net@v0.52.0"
            mod.mkdir(parents=True)
            (mod / "go.mod").write_text("module golang.org/x/net\n")
            for d in (mod, mod.parent, mod.parent.parent):
                d.chmod(0o555)
            return floor.Check("osv-scanner", "1.0", status="nothing")

        def nothing(name):
            return lambda *a, **kw: floor.Check(name, "1.0", status="nothing")
        stubs = {f"run_{n}": nothing(n) for n in ("gitleaks", "zizmor", "actionlint", "shellcheck", "deno", "eslint")}
        with mock.patch.multiple(floor, run_osv=leaves_go_cache, **stubs), \
                mock.patch.object(floor.tempfile, "tempdir", str(temp)):
            sha, _, checks = floor.run(repo, "HEAD", self.tmp / "cache")
        self.assertEqual(len(checks), 7)
        self.assertEqual(list(temp.iterdir()), [])


@unittest.skipUnless(all(shutil.which(t, path="/usr/bin") for t in TOOLS), "a floor tool is not installed")
class Live(Base):
    def test_floor_on_a_synthetic_repo(self):
        repo = make_repo(self.tmp)
        sha, unread, checks = floor.run(repo, "HEAD", self.tmp / "cache")
        by = {c.tool: c for c in checks}
        self.assertEqual(sha, gitrange.resolve(repo, "HEAD"))
        self.assertEqual(unread, [("link", "symlink")])
        self.assertTrue(all(c.status in ("ran", "nothing") for c in checks), [c.record() for c in checks])
        self.assertTrue(any(f["file"] == "config.py" for f in by["gitleaks"].findings))
        self.assertNotIn("Z7Q3JX4MRT2VWNBA", repr(by["gitleaks"].findings))
        self.assertEqual(by["osv-scanner"].status, "nothing")           # no lockfile: nothing downloaded
        self.assertEqual([f["file"] for f in by["osv-scanner"].findings], ["web/package.json"])
        self.assertIn("template-injection", repr(by["zizmor"].findings))
        self.assertEqual([f["severity"] for f in by["actionlint"].findings], ["MEDIUM"])
        self.assertEqual(sorted((f["file"], f["lines"][0].split()[0]) for f in by["shellcheck"].findings),
                         [("scripts/run.sh", "SC2086"), ("scripts/run.sh", "SC2115")])   # SC2086 on rm: D-130
        self.assertEqual([f["file"] for f in by["deno lint"].findings], ["web/app.js"])
        self.assertEqual([(f["file"], f["lines"][0].split()[0]) for f in by["eslint"].findings],
                         [("web/app.js", "no-eval")])
        self.assertTrue(all(c.version not in ("", "unknown") for c in checks))

    def test_a_long_line_does_not_hold_the_count_of_silenced_lines(self):   # D-235
        (self.tmp / "x.sh").write_text("# shellcheck a " * 20_000 + "\n#shellcheck source=/dev/null  disable=SC1\n"
                                       "# disable= shellcheck \n")
        started = time.monotonic()
        self.assertEqual(floor.silenced(self.tmp, ["x.sh"], *floor.SHELLCHECK_QUIET), 1)
        self.assertLess(time.monotonic() - started, 2)

    def test_the_tree_cannot_silence_a_scanner(self):   # D-230
        repo = make_repo(self.tmp)
        script = "#!/bin/sh\nrm -rf $1/*\n"
        workflow = repo / ".github" / "workflows" / "ci.yml"
        for name, text in {".shellcheckrc": "disable=all\n", "zizmor.yml": "rules:\n  template-injection:\n    disable: true\n",
                           "--severity=error": script, "quiet.sh": "#!/bin/sh\n# shellcheck disable=SC2115,SC2086\nrm -rf $1/*\n",
                           "quiet.ts": "// deno-lint-ignore-file\nexport const f = (x: string) => eval(x);\n"}.items():
            (repo / name).write_text(text)
        workflow.write_text(workflow.read_text().replace('title }}"', 'title }}" # zizmor: ignore[template-injection]'))
        git(repo, "add", "-A")
        git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "silence")
        by = {c.tool: c for c in floor.run(repo, "HEAD", self.tmp / "cache", own=True)[2]}
        self.assertIn("template-injection", repr(by["zizmor"].findings))
        self.assertEqual({f["file"] for f in by["shellcheck"].findings}, {"scripts/run.sh", "--severity=error"})
        self.assertEqual((by["shellcheck"].silenced, by["deno lint"].silenced), (1, 1))
        self.assertEqual(by["shellcheck"].record()["silenced"], 1)

    def test_a_saved_page_is_not_scanned(self):
        repo = make_repo(self.tmp)
        add_saved_page(repo)
        _, unread, checks = floor.run(repo, "HEAD", self.tmp / "cache")
        self.assertIn(("docs/page.html", "browser-saved page, 2 file(s) not scanned"), unread)
        by = {c.tool: c for c in checks}
        self.assertTrue(by["gitleaks"].raw > len(by["gitleaks"].findings), by["gitleaks"].record())   # counted
        for c in checks:
            self.assertFalse([f for f in c.findings if f["file"].startswith("docs/")], c.tool)
        self.assertTrue(any(f["file"] == "config.py" for f in by["gitleaks"].findings))


if __name__ == "__main__":
    unittest.main()
