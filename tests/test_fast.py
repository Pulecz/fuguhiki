"""Tests for fuguhiki/own/fast.py (T-029; D-124..D-126): the commit fast pass over a synthetic repo's staged index.
A staged secret blocks with its value never printed, also behind `gitleaks:allow`; a shell error blocks and a warning
only prints; a package a staged lockfile adds blocks when its registry has no such name or it is younger than 14 days,
a crates.io version whose publisher is new blocks; an accepted hit passes; a registry with no answer is exit 2; an npm
lockfile prints "not vetted". gitleaks and shellcheck are the real ones (skipped where missing); the registries are a
fake, so no network."""
import base64
import contextlib
import datetime
import gc
import hashlib
import http.client
import http.server
import io
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import types
import unittest
import urllib.error
import warnings
import zipfile
from unittest import mock

from fuguhiki import cli, gitrange
from fuguhiki.own import fast

NOW = datetime.datetime(2026, 10, 22, tzinfo=datetime.UTC)
OLD = "2015-05-01T00:00:00Z"
KEY = "AKIA" + "Z7Q3JX4MRT2VWNBA"
CRATES = "registry+https://github.com/rust-lang/crates.io-index"
REGISTRY = {
    "https://crates.io/api/v1/crates/serde_json": (200, {"crate": {"created_at": OLD}, "versions": [{"num": "1.0.0"}]}),
    "https://crates.io/api/v1/crates/fresh": (200, {"crate": {"created_at": "2026-10-19T00:00:00Z"},
                                                    "versions": [{"num": "0.1.0"}]}),
    "https://crates.io/api/v1/crates/hijacked": (200, {"crate": {"created_at": OLD}, "versions": [{"num": "0.3.9"}]}),
    "https://crates.io/api/v1/crates/evil-crate": (200, {"crate": {"created_at": OLD}, "versions": [{"num": "1.0.0"}]}),
    "https://crates.io/api/v1/crates/serde-jsonn": (404, None),
    "https://crates.io/api/v1/crates/serde": (200, {"crate": {"created_at": OLD}, "versions": [
        {"num": v, "created_at": f"20{20 + i}-01-01T00:00:00Z", "published_by": {"login": by}}
        for i, (v, by) in enumerate((("1.0.0", "oli"), ("1.0.1", "dtolnay"), ("1.0.2", "mallory"), ("1.0.3", "oli")))]}),
    "https://pypi.org/pypi/urllib3/json": (200, {"releases": {"1.0": [{"upload_time_iso_8601": OLD}]}}),
    "https://pypi.org/pypi/reqeusts/json": (404, None),
    # npm's full documents, cut to the fields the pass reads (S15)
    "https://registry.npmjs.org/left-pad": (200, {"time": {"created": OLD}, "versions": {"1.3.0": {}}}),
    "https://registry.npmjs.org/evilnpm": (200, {"time": {"created": OLD}, "versions": {"2.0.0": {}, "9.9.9": {}}}),
    "https://registry.npmjs.org/hijacked": (200, {"time": {"created": OLD}, "versions": {"1.2.3": {}, "1.2.4": {}}}),
    "https://registry.npmjs.org/old-evil": (200, {"time": {"created": OLD}, "versions": {"1.0.0": {}}}),
    "https://registry.npmjs.org/@scope%2Fkit": (200, {"time": {"created": OLD}, "versions": {"2.1.0": {}}}),
    "https://registry.npmjs.org/fresh-npm": (200, {"time": {"created": "2026-10-19T00:00:00Z"},
                                                   "versions": {"0.1.0": {}}}),
    "https://registry.npmjs.org/held": (200, {"time": {"created": OLD}, "versions": {"0.0.1-security": {}}}),
    "https://registry.npmjs.org/held-again": (200, {"time": {"created": OLD}, "versions": {"0.0.1-security.2": {}}}),
    "https://registry.npmjs.org/unpublished": (200, {"time": {"created": OLD}, "versions": {}}),
    "https://registry.npmjs.org/lodahs": (200, {"time": {"created": OLD}, "versions": {"1.0.0": {}}}),
    "https://pypi.org/pypi/definitely-not-requests/json": (200, {"releases": {"1.0": [{"upload_time_iso_8601": OLD}]}}),
    "https://pypi.org/pypi/liblxml3/json": (200, {"releases": {"1.0": [{"upload_time_iso_8601": OLD}]}}),
    "https://pypi.org/pypi/async-mega-py/json": (200, {"releases": {"1.0": [{"upload_time_iso_8601": OLD}]}}),
    "https://registry.npmjs.org/no-such-npm": (404, None),
    "https://registry.npmjs.org/compromised": (200, {"time": {"created": OLD}, "versions": {"1.0.0": {},
                                                                                          "1.0.2": {}}}),
}


REGISTRY.update({   # names a pyproject.toml adds (D-169)
    "https://pypi.org/pypi/fresh-py/json": (200, {"releases": {"0.1": [{"upload_time_iso_8601": "2026-10-19T00:00:00Z"}]}}),
    "https://pypi.org/pypi/setuptols/json": (404, None),
    "https://pypi.org/pypi/evilpy/json": (200, {"releases": {"1.0": [{"upload_time_iso_8601": OLD}]}}),
    "https://pypi.org/pypi/partly-evil/json": (200, {"releases": {"1.0": [{"upload_time_iso_8601": OLD}]}}),
})
PYPROJECT = """[project]
name = "Tool"
dependencies = ["urllib3>=1", "reqeusts>=2", "requests", "Fresh_Py ; python_version > '3.8'", "local-thing @ file:///x",
                "tool[test]", "member", "gitdep"]
[project.optional-dependencies]
extra = ["urllib3[socks]"]
[dependency-groups]
dev = ["urllib3", {include-group = "extra"}]
[build-system]
requires = ["setuptols>=61"]
[tool.uv.sources]
member = { workspace = true }
gitdep = { git = "https://example.com/gitdep" }
"""


# Go (D-168): the checksum database's answers as text, the record numbers made up. NOW's mark is 2026-10-08's: the
# first index entry the database answers for (the ghost it lacks is skipped) is record 1000.
SUMDB = "https://sum.golang.org/lookup/"


def go_lookup(path, version, record, digest):
    return 200, (f"{record}\n{path} {version} {digest}\n{path} {version}/go.mod h1:mod=\n\ngo.sum database tree\n"
                 "2000\nroot=\n\n-- sum.golang.org sig=\n")


TOML = ("github.com/BurntSushi/toml", "v1.4.0", "h1:toml140=")
OLDMOD = ("example.com/oldmod", "v2.0.0", "h1:old200=")       # a fresh release of an old module
FRESH = ("example.com/fresh", "v0.1.0", "h1:fresh=")
PSEUDO = ("example.com/pseudo", "v0.0.0-20261020000000-abcdef123456", "h1:pseudo=")
NOSUCH = ("example.com/nosuch", "v1.0.0", "h1:nosuch=")
BOLT = ("github.com/boltdb-go/bolt", "v1.3.1", "h1:bolt=")
REGISTRY.update({
    "https://index.golang.org/index?since=2026-10-08T00:00:00Z&limit=10": (200, (
        '{"Path":"example.com/ghost","Version":"v1.0.0","Timestamp":"2026-10-08T00:00:00.1Z"}\n'
        '{"Path":"example.com/daymark","Version":"v1.0.0","Timestamp":"2026-10-08T00:00:00.2Z"}\n')),
    SUMDB + "example.com/ghost@v1.0.0": (404, None),
    SUMDB + "example.com/daymark@v1.0.0": go_lookup("example.com/daymark", "v1.0.0", 1000, "h1:mark="),
    SUMDB + "github.com/!burnt!sushi/toml@v1.4.0": go_lookup(*TOML[:2], 500, TOML[2]),
    SUMDB + "github.com/!burnt!sushi/toml@v1.4.1": go_lookup(TOML[0], "v1.4.1", 1200, "h1:toml141="),
    SUMDB + "github.com/!burnt!sushi/toml@v1.5.0": (404, None),
    SUMDB + "example.com/oldmod@v2.0.0": go_lookup(*OLDMOD[:2], 1600, OLDMOD[2]),
    "https://proxy.golang.org/example.com/oldmod/@v/list": (200, "v2.0.0\nv1.5.0\nv1.0.0\n"),
    SUMDB + "example.com/oldmod@v1.0.0": go_lookup(OLDMOD[0], "v1.0.0", 100, "h1:old100="),
    SUMDB + "example.com/fresh@v0.1.0": go_lookup(*FRESH[:2], 1500, FRESH[2]),
    "https://proxy.golang.org/example.com/fresh/@v/list": (200, "v0.1.0\n"),
    SUMDB + f"example.com/pseudo@{PSEUDO[1]}": go_lookup(*PSEUDO[:2], 1700, PSEUDO[2]),
    "https://proxy.golang.org/example.com/pseudo/@v/list": (200, ""),
    SUMDB + "example.com/nosuch@v1.0.0": (404, None),
    SUMDB + "example.com/tampered@v1.0.0": go_lookup("example.com/tampered", "v1.0.0", 200, "h1:real="),
    SUMDB + "github.com/boltdb-go/bolt@v1.3.1": go_lookup(*BOLT[:2], 300, BOLT[2]),
})


def gosum(*modules):
    return "".join(f"{p} {v} {h}\n{p} {v}/go.mod h1:mod=\n" for p, v, h in modules)


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=gitrange.git_env())


def cargo_lock(*crates):
    out = 'version = 4\n\n[[package]]\nname = "toy"\nversion = "0.1.0"\n'
    for name, version in crates:
        out += f'\n[[package]]\nname = "{name}"\nversion = "{version}"\nsource = "{CRATES}"\n'
    return out


def uv_lock(*names):
    out = 'version = 1\n\n[[package]]\nname = "toy"\nversion = "0.1.0"\nsource = { editable = "." }\n'
    for name in names:
        out += f'\n[[package]]\nname = "{name}"\nversion = "1.0"\nsource = {{ registry = "https://pypi.org/simple" }}\n'
    return out


class Fake:
    def __init__(self, down=False):
        self.calls, self.down = [], down

    def __call__(self, url):
        self.calls.append(url)
        if self.down:
            raise fast.FastError(f"{url}: no answer (test)")
        return REGISTRY[url]


@unittest.skipUnless(all(shutil.which(t, path="/usr/bin") for t in ("gitleaks", "shellcheck")),
                     "gitleaks or shellcheck is not installed")
class Pass(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-fast-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.repo = self.tmp / "repo"
        git(self.tmp, "init", "-q", "-b", "main", str(self.repo))
        self.write("README", "toy\n")
        self.write("Cargo.lock", cargo_lock(("serde", "1.0.0")))
        self.write("uv.lock", uv_lock("requests"))
        git(self.repo, "add", "-A")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init")

    def write(self, rel, text):
        path = self.repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def stage(self, rel, text):
        self.write(rel, text)
        git(self.repo, "add", rel)

    def run_fast(self, fake=None, accepted=None, cache=None, slow=False):
        fake = fake or Fake()
        return fast.run(self.repo, accepted, get=fake, now=NOW, cache=cache, slow=slow, sleep=lambda s: None), fake

    def blocking(self, result):
        return [h.key for h in result.blocked]

    def test_an_odd_name_or_answer_stops_the_commit_and_says_which(self):   # D-240
        self.stage("package-lock.json", json.dumps({"packages": {"node_modules/a": {"name": "\ud800", "version": "1.0.0"}}}))
        with self.assertRaisesRegex(fast.FastError, "npm .*cannot be read"):
            self.run_fast()
        git(self.repo, "rm", "-qf", "package-lock.json")
        self.stage("uv.lock", uv_lock("requests", "odd-one"))
        for body in (["x"], {"releases": [7]}, {"releases": {"1.0": [7]}}, {"releases": {"1.0": [{"upload_time_iso_8601": "soon"}]}},
                     {"releases": {"1.0": [{"upload_time_iso_8601": 7}]}}):
            with self.subTest(body=body), self.assertRaisesRegex(fast.FastError, "pypi odd-one: .*cannot be read"):
                self.run_fast(lambda url: (200, body))

    def test_clean_change_passes_without_a_lookup(self):
        self.stage("README", "toy 2\n")
        result, fake = self.run_fast()
        self.assertEqual((result.hits, result.notes, fake.calls), ([], [], []))
        self.assertEqual(set(result.times), {"index", "secrets", "shell", "packages", "malicious", "lookalike"})

    def test_secret_blocks_redacted_also_behind_gitleaks_allow(self):
        for line in (f'KEY = "{KEY}"\n', f'KEY = "{KEY}"  # gitleaks:allow\n'):
            with self.subTest(line=line[-20:]):
                self.stage("config.py", line)
                self.stage(".gitleaks.toml", '[extend]\nuseDefault = true\n[allowlist]\npaths = ["config.py"]\n')
                result, _ = self.run_fast()
                self.assertEqual(self.blocking(result), ["config.py:aws-access-token"])
                self.assertNotIn(KEY[4:], repr(result))

    def test_attributes_hide_no_secret(self):   # D-232: `-diff` made git print "Binary files differ"
        self.stage(".gitattributes", "config.py -diff\n*.env binary\n")
        self.stage("config.py", f'KEY = "{KEY}"\n')
        self.stage("x.env", f'KEY="{KEY}"\n')
        self.assertEqual(sorted(self.blocking(self.run_fast()[0])), ["config.py:aws-access-token", "x.env:aws-access-token"])

    def test_a_shellcheckrc_silences_nothing(self):   # D-232
        self.stage(".shellcheckrc", "disable=all\n")
        self.stage("warn.sh", "#!/bin/sh\nrm -rf $1/*\n")
        self.assertTrue([h for h in self.run_fast()[0].hits if h.check == "shell"])

    def test_a_directory_named_like_an_index_stage_hides_nothing(self):   # D-232
        self.stage("1:x/Cargo.lock", cargo_lock(("serde-jsonn", "1.0.0")))
        self.stage("1:x/broken.sh", "#!/bin/bash\nif [ -n \"$1\" ]; then\n  echo x\n")
        blocking = self.blocking(self.run_fast()[0])
        self.assertIn("crates.io:serde-jsonn", blocking)
        self.assertTrue([k for k in blocking if k.startswith("1:x/broken.sh:SC")], blocking)

    def test_a_submodule_is_no_file(self):
        head = subprocess.run(["git", "-C", str(self.repo), "rev-parse", "HEAD"], check=True, capture_output=True,
                              text=True, env=gitrange.git_env()).stdout.strip()
        git(self.repo, "update-index", "--add", "--cacheinfo", f"160000,{head},vendor/sub")
        self.assertEqual(self.run_fast()[0].hits, [])

    def test_shell_error_blocks_warning_prints(self):
        self.stage("warn.sh", "#!/bin/sh\nrm -rf $1/*\n")
        result, _ = self.run_fast()
        self.assertEqual(self.blocking(result), [])
        self.assertTrue(any(h.check == "shell" and not h.blocks for h in result.hits))
        self.stage("tools/broken", "#!/bin/bash\nif [ -n \"$1\" ]; then\n  echo x\n")
        result, _ = self.run_fast()
        self.assertTrue(self.blocking(result))
        self.assertTrue(all(k.startswith("tools/broken:SC") for k in self.blocking(result)))

    def index_mode(self, rel):
        return subprocess.run(["git", "-C", str(self.repo), "ls-files", "-s", "--", rel], check=True,
                              capture_output=True, text=True, env=gitrange.git_env()).stdout

    def test_staged_symlink_is_no_script_a_file_holding_its_path_is(self):
        """D-213, T-125: the standard's handoff 2026-12-15 item 1, its own test."""
        (self.repo / "templates").mkdir()
        self.stage("templates/x.sh", "#!/bin/sh\necho ok\n")
        (self.repo / "scripts").mkdir()
        (self.repo / "scripts/x.sh").symlink_to("../templates/x.sh")
        git(self.repo, "add", "scripts/x.sh")
        self.assertTrue(self.index_mode("scripts/x.sh").startswith("120000"))
        result, _ = self.run_fast()
        self.assertEqual((self.blocking(result), [h for h in result.hits if h.check == "shell"]), ([], []))
        (self.repo / "scripts/x.sh").unlink()
        git(self.repo, "rm", "-q", "--cached", "scripts/x.sh")
        self.stage("scripts/x.sh", "../templates/x.sh")
        self.assertTrue(self.index_mode("scripts/x.sh").startswith("100644"))
        result, _ = self.run_fast()
        self.assertIn("scripts/x.sh:SC2148", self.blocking(result))

    def test_added_crates_missing_and_young_block_old_passes(self):
        self.stage("Cargo.lock", cargo_lock(("serde", "1.0.0"), ("serde_json", "1.0.0"), ("fresh", "0.1.0"),
                                            ("serde-jsonn", "1.0.0")))
        result, fake = self.run_fast()
        self.assertEqual(sorted(self.blocking(result)), ["crates.io:fresh", "crates.io:serde-jsonn"])
        self.assertEqual(len(fake.calls), 3)   # serde is unchanged: never looked up

    def test_new_publisher_blocks_an_earlier_one_passes(self):
        self.stage("Cargo.lock", cargo_lock(("serde", "1.0.1")))   # HEAD has 1.0.0 (oli), dtolnay is new to it
        result, _ = self.run_fast()
        self.assertEqual(self.blocking(result), ["crates.io:serde"])
        self.write("Cargo.lock", cargo_lock(("serde", "1.0.1")))
        git(self.repo, "add", "Cargo.lock")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "1.0.1")
        self.stage("Cargo.lock", cargo_lock(("serde", "1.0.2")))   # mallory published nothing before
        result, _ = self.run_fast()
        self.assertEqual(self.blocking(result), ["crates.io:serde"])
        self.assertIn("mallory", result.blocked[0].text)
        self.stage("Cargo.lock", cargo_lock(("serde", "1.0.3")))   # oli: not the old version's, but published 1.0.0
        result, _ = self.run_fast()
        self.assertEqual(result.hits, [])

    def test_pypi_missing_blocks_old_passes(self):
        self.stage("uv.lock", uv_lock("requests", "urllib3", "reqeusts"))
        result, _ = self.run_fast()
        self.assertEqual(self.blocking(result), ["pypi:reqeusts"])

    def test_accepted_hit_passes(self):
        self.stage("Cargo.lock", cargo_lock(("serde", "1.0.0"), ("fresh", "0.1.0")))
        result, _ = self.run_fast(accepted={"crates.io:fresh": "read its source, 2026-10-22"})
        self.assertEqual(result.blocked, [])
        self.assertEqual(result.hits[0].accepted, "read its source, 2026-10-22")

    def test_registry_without_answer_cannot_run(self):
        self.stage("Cargo.lock", cargo_lock(("serde", "1.0.0"), ("fresh", "0.1.0")))
        with self.assertRaisesRegex(fast.FastError, "no answer"):
            self.run_fast(Fake(down=True))

    def test_cap_stops_at_commit_slow_runs_and_fills_the_cache(self):
        names = [(f"crate{i}", "1.0.0") for i in range(fast.CAP + 1)]
        self.stage("Cargo.lock", cargo_lock(("serde", "1.0.0"), *names))
        many = {f"https://crates.io/api/v1/crates/{n}": (200, {"crate": {"created_at": OLD}, "versions": [{"num": "1.0.0"}]})
                for n, _ in names}
        fake, cache = Fake(), {}
        with mock.patch.dict(REGISTRY, many):
            with self.assertRaisesRegex(fast.FastError, "own fast --slow"):
                self.run_fast(fake, cache=cache)
            self.assertEqual(fake.calls, [])
            result, fake = self.run_fast(cache=cache, slow=True)
            self.assertEqual((result.blocked, result.lookups), ([], fast.CAP + 1))
            result, fake = self.run_fast(cache=cache)
            self.assertEqual((result.blocked, result.lookups, fake.calls), ([], 0, []))

    def test_other_lockfiles_not_vetted(self):
        self.stage("web/yarn.lock", "# yarn lockfile v1\n")
        self.stage("web/package-lock.json", "{}\n")
        result, fake = self.run_fast()
        self.assertEqual(result.notes, ["not vetted: web/yarn.lock (no registry D-row for it, D-125)",
                                        "not checked against OSV's malicious list: web/package-lock.json (no OSV "
                                        "cache given)",
                                        "not checked against Datadog's list: web/package-lock.json (none fetched; "
                                        "`own fast --fetch-datadog`, D-140)"])
        self.assertEqual((result.blocked, fake.calls), ([], []))

    def test_a_lockfile_of_a_kind_nobody_knows_here_is_named(self):   # D-300
        names = ["bun.lock", "bun.lockb", "deno.lock", "gems.locked", "go.work.sum", "Package.resolved", "packages.lock.json",
                 "pdm.lock", "pylock.dev.toml", "requirements-dev.txt", "web/Yarn.lock", "x/gradle.lockfile"]
        for name in [*names, "go.mod", "clock.json", "lock.py", "blocked", "requirements.md"]:
            self.stage(name, "x\n")
        (self.repo / "poetry.lock").symlink_to("bun.lock")
        git(self.repo, "add", "poetry.lock")
        result, fake = self.run_fast()
        self.assertEqual(sorted(n.split(" (")[0].removeprefix("not vetted: ") for n in result.notes), sorted([*names, "poetry.lock"]))
        self.assertEqual((result.blocked, fake.calls), ([], []))

    def test_a_shrinkwrap_is_read_as_a_package_lock(self):   # D-300: npm before 12 takes it instead of the other
        self.stage("package-lock.json", self.npm_lock())
        self.stage("npm-shrinkwrap.json", self.npm_lock(("no-such-npm", "1.0.0")))
        self.assertEqual(self.blocking(self.run_fast()[0]), ["npm:no-such-npm"])

    def test_a_package_under_another_key_is_read(self):   # D-300: uv's `distribution`, and the root of an old Cargo.lock
        for name, text, blocked in (
                ("uv.lock", uv_lock("reqeusts").replace("[[package]]", "[[distribution]]"), "pypi:reqeusts"),
                ("Cargo.lock", "[root]".join(cargo_lock(("serde-jsonn", "1.0.0")).rsplit("[[package]]", 1)), "crates.io:serde-jsonn")):
            with self.subTest(name=name):
                self.stage(name, text)
                self.assertIn(blocked, self.blocking(self.run_fast()[0]))

    def npm_lock(self, *entries, resolved=True):
        return json.dumps({"lockfileVersion": 3, "packages": {"": {}, **{
            f"node_modules/{name}": {"version": version, **({"resolved": (
                f"https://registry.npmjs.org/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz")} if resolved else {})}
            for name, version in entries}}})

    def test_npm_packages_vetted(self):
        self.stage("package-lock.json", self.npm_lock(("left-pad", "1.3.0"), ("compromised", "1.0.0")))
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "npm base")
        self.stage("package-lock.json", self.npm_lock(
            ("left-pad", "1.3.0"), ("@scope/kit", "2.1.0"), ("fresh-npm", "0.1.0"), ("held", "1.0.0"),
            ("unpublished", "1.0.0"), ("no-such-npm", "1.0.0"), ("compromised", "1.0.1"),
            ("held-again", "0.0.1-security.2")))
        result, fake = self.run_fast()
        # the placeholder (also `.N`, staged at it: S17) and zero versions read as removed, like a 404 (S15); a changed
        # version npm removed blocks
        self.assertEqual(sorted(self.blocking(result)), ["npm:compromised", "npm:fresh-npm", "npm:held",
                                                         "npm:held-again", "npm:no-such-npm", "npm:unpublished"])
        self.assertIn("https://registry.npmjs.org/@scope%2Fkit", fake.calls)
        self.assertIn("package: npm has no compromised 1.0.1 (removed, as npm does",
                      [h.text for h in result.blocked if h.key == "npm:compromised"][0])
        self.stage("package-lock.json", self.npm_lock(("left-pad", "1.3.0"), ("compromised", "1.0.2")))
        self.assertEqual(self.run_fast()[0].blocked, [])

    def test_a_file_from_another_place_than_the_package_s_own_blocks(self):   # D-232
        npm = json.loads(self.npm_lock(("left-pad", "1.3.0"), ("@scope/kit", "2.1.0")))
        npm["packages"]["node_modules/left-pad"]["resolved"] = "https://registry.npmjs.org/evilnpm/-/evilnpm-2.0.0.tgz"
        npm["packages"]["node_modules/@scope/kit"]["resolved"] = "https://registry.npmjs.org/@scope%2fkit/-/kit-2.1.0.tgz"
        self.stage("package-lock.json", json.dumps(npm))
        good = "https://files.pythonhosted.org/packages/aa/bb/"
        files = {"urllib3-1.0-py3-none-any.whl": good, "evil-1.0-py3-none-any.whl": good, "urllib3-1.0.tar.gz": "https://h/"}
        for name, host in files.items():
            with self.subTest(name=name):
                self.stage("uv.lock", uv_lock("requests", "urllib3") + f'wheels = [{{ url = "{host}{name}" }}]\n')
                want = ["npm:left-pad"] + (["pypi:urllib3"] if name != "urllib3-1.0-py3-none-any.whl" else [])
                self.assertEqual(self.blocking(self.run_fast()[0]), want)
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "taken as it is")
        self.stage("README", "other\n")
        self.assertEqual(self.blocking(self.run_fast()[0]), [])

    def test_a_file_of_a_project_or_version_that_only_starts_alike(self):   # D-235
        for file, name, version, own in (
                ("requests-2.32.3.tar.gz", "requests", "2.32.3", True),
                ("requests_2_32_3-1.0.tar.gz", "requests", "2.32.3", False),
                ("requests-2.32.3.5.tar.gz", "requests", "2.32.3", False),
                ("python-dateutil-2.9.0.post0.tar.gz", "python-dateutil", "2.9.0.post0", True),
                ("zope.interface-5.0.zip", "zope-interface", "5.0.0", True),
                ("Foo_Bar-1.0_beta2-py3-none-any.whl", "foo-bar", "1.0b2", True),
                ("foo-1.0-1-cp314-cp314-linux_x86_64.whl", "foo", "1.0", True),
                ("foo-1.0.1-py3-none-any.whl", "foo", "1.0", False),
                ("foo-2020.01.02.tar.gz", "foo", "2020.1.2", True),
                ("foo-1.0.exe", "foo", "1.0", False)):
            with self.subTest(file=file):
                self.assertEqual(fast._is_pypi_file(file, name, version), own)

    def test_a_file_from_any_web_address_blocks(self):   # D-235
        for url in ("https://evil.example/x.tgz", "https://registry.npmjs.org:443/left-pad/-/left-pad-1.3.0.tgz",
                    "HTTP://evil.example/x.tgz"):
            with self.subTest(url=url):
                lock = json.loads(self.npm_lock(("left-pad", "1.3.0")))
                lock["packages"]["node_modules/left-pad"]["resolved"] = url
                self.stage("package-lock.json", json.dumps(lock))
                self.assertEqual(self.blocking(self.run_fast()[0]), ["npm:left-pad"])
        self.stage("package-lock.json", self.npm_lock(("left-pad", "1.3.0")))
        self.stage("uv.lock", 'version = 1\n\n[[package]]\nname = "kit"\nversion = "1.0"\n'
                              'source = { url = "https://evil.example/kit-1.0-py3-none-any.whl" }\n')
        result = self.run_fast()[0]
        self.assertEqual(self.blocking(result), ["pypi:kit"])
        self.assertIn("not vetted: uv.lock kit (not from pypi)", result.notes)

    def test_a_package_that_leaves_its_registry_blocks_a_new_one_from_git_is_a_note(self):   # D-235
        base = subprocess.run(["git", "-C", str(self.repo), "show", "HEAD:Cargo.lock"], check=True, capture_output=True,
                              text=True, env=gitrange.git_env()).stdout
        self.assertEqual(base, cargo_lock(("serde", "1.0.0")))
        self.stage("Cargo.lock", base + '\n[[package]]\nname = "mine"\nversion = "1.0.0"\nsource = "git+https://h/mine#abc"\n')
        result = self.run_fast()[0]
        self.assertEqual(self.blocking(result), [])
        self.assertIn("not vetted: Cargo.lock mine (not from crates.io)", result.notes)
        self.stage("Cargo.lock", base.replace(CRATES, "git+https://evil.example/serde#abc"))
        self.assertEqual(self.blocking(self.run_fast()[0]), ["crates.io:serde"])
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "taken as it is")
        self.stage("README", "other\n")
        self.assertEqual(self.blocking(self.run_fast()[0]), [])

    def test_both_trees_of_a_package_lock_are_read(self):   # D-235
        old = {"no-such-npm": {"version": "1.0.0"}}
        for packages in ({"": {}}, {}):
            with self.subTest(packages=packages):
                self.stage("package-lock.json", json.dumps({"lockfileVersion": 2, "packages": packages, "dependencies": old}))
                self.assertEqual(self.blocking(self.run_fast()[0]), ["npm:no-such-npm"])
        self.stage("package-lock.json", json.dumps({"packages": ["x"], "dependencies": old}))
        with self.assertRaisesRegex(fast.FastError, "`packages` is not a table"):
            self.run_fast()

    def test_a_source_in_the_version_of_an_old_lockfile(self):   # D-235
        self.stage("package-lock.json", json.dumps({"lockfileVersion": 1, "dependencies": {
            "mine": {"version": "git+ssh://git@example.net/mine.git#abc"}, "ws": {"version": "file:packages/ws"},
            "evil": {"version": "https://evil.example/x.tgz"}}}))
        result, fake = self.run_fast()
        self.assertEqual((self.blocking(result), fake.calls), (["npm:evil"], []))
        self.assertIn("not vetted: package-lock.json mine (not from npm)", result.notes)
        self.assertNotIn(" ws ", " ".join(result.notes))

    def test_an_archive_of_this_disk_is_a_source_a_folder_is_not(self):   # D-236
        text = json.dumps({"lockfileVersion": 1, "dependencies": {
            "ws": {"version": "file:packages/ws"}, "a": {"version": "file:vendor/a.tgz"},
            "b": {"version": "file:vendor/B.TAR.GZ"}, "d": {"version": "file:vendor/a\nb.tgz"},
            "c": {"version": "file:packages/c", "resolved": "https://evil.example/c.tgz"}}})
        self.assertEqual(fast.packages(fast.NPM, text), ({}, {"a", "b", "c", "d"}))

    def test_a_version_from_two_sources_pins_nothing(self):   # D-238
        """The hash that one of them lists may be the clean file, while uv installs what the other lists."""
        def table(source, digest):
            return (f'[[package]]\nname = "a"\nversion = "1"\nsource = {{ registry = "{source}" }}\n'
                    f'wheels = [{{ url = "u", hash = "sha256:{digest}" }}]\n')
        one, two = table("https://pypi.org/simple", "aa"), table("https://corp.example/simple", "bb")
        key = fast.locked_key(fast.PYPI, "A", "1.0")
        self.assertEqual(fast.locked_files(fast.PYPI, one), {key: [("u", "sha256:aa")]})
        spelled = two.replace('"a"', '"A"').replace('"1"', '"1.0.0"')   # the same name and version for PyPI (D-239)
        for text in (one + two, two + one, one + two + one, one + spelled,
                     one.replace("}]", '}, { url = "no hash" }]'), one.replace("}]", '}, { hash = "sha256:cc" }]'),
                     one.replace("}]", "}, 7]"), one + 'sdist = "x"\n'):
            self.assertEqual(fast.locked_files(fast.PYPI, text), {}, text)

    def test_the_name_of_a_pypi_file_is_the_one_that_is_fetched(self):   # D-236
        def hits(url):
            lock = uv_lock("requests").rstrip("\n") + f'\nsdist = {{ url = "{url}", hash = "sha256:00" }}\n'
            return len(fast.file_urls(fast.PYPI, lock))
        root = "https://files.pythonhosted.org/packages/aa/bb/"
        self.assertEqual(hits(root + "requests-1.0.tar.gz"), 0)
        self.assertEqual(hits(root + "requests-1.0%2Blocal.tar.gz"), 1)   # another version
        for tail in ("evil-1.0.tar.gz?/requests-1.0.tar.gz", "evil-1.0.tar.gz#/requests-1.0.tar.gz",
                     "evil-1.0.tar.gz%3F/requests-1.0.tar.gz", "../evil/requests-1.0.tar.gz", "requests-1.0.tar.gz?x"):
            with self.subTest(tail=tail):
                self.assertEqual(hits(root + tail), 1)
        started = time.process_time()
        self.assertEqual(hits(root + "-" * 100_000 + ".tar.gz"), 1)   # ten gigabytes of places to part it
        self.assertLess(time.process_time() - started, 1)

    def test_a_lockfile_that_is_a_link_blocks(self):   # D-235
        self.stage("deps.txt", self.npm_lock(("no-such-npm", "1.0.0")))
        (self.repo / "web").mkdir()
        for name in ("package-lock.json", "web/pyproject.toml", "notes.txt"):
            (self.repo / name).symlink_to("deps.txt")
            git(self.repo, "add", name)
        self.assertEqual(self.blocking(self.run_fast()[0]), ["npm:package-lock.json", "pypi:web/pyproject.toml"])

    def test_a_link_at_head_is_no_old_lockfile(self):   # D-302: its blob is its target's name, and that can read as a lockfile
        for name in ("package-lock.json", "web/package-lock.json"):
            (self.repo / name).parent.mkdir(exist_ok=True)
            (self.repo / name).symlink_to('{"dependencies": {"no-such-npm": {"version": "1.0.0"}}}')
            git(self.repo, "add", name)
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "links")
        for name in ("package-lock.json", "web/package-lock.json"):
            (self.repo / name).unlink()
            self.stage(name, self.npm_lock(("no-such-npm", "1.0.0")))
        self.assertEqual(self.blocking(self.run_fast()[0]), ["npm:no-such-npm"] * 2)

    def test_a_link_beside_a_manifest_holds_no_names(self):   # D-302
        (self.repo / "web").mkdir()
        (self.repo / "web/uv.lock").symlink_to('package = [{name = "reqeusts", version = "1.0"}]')
        git(self.repo, "add", "web/uv.lock")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "a link")
        self.stage("web/pyproject.toml", '[project]\nname = "x"\ndependencies = ["reqeusts"]\n')
        self.assertEqual(self.blocking(self.run_fast()[0]), ["pypi:reqeusts"])

    def test_an_npm_alias_is_vetted_under_its_own_name(self):
        self.stage("package-lock.json", json.dumps({"lockfileVersion": 1, "dependencies": {
            "left-pad": {"version": "npm:no-such-npm@1.0.0"}}}))
        self.assertEqual(self.blocking(self.run_fast()[0]), ["npm:no-such-npm"])

    def test_npm_git_source_not_vetted(self):
        self.stage("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/mine": {
            "version": "1.0.0", "resolved": "git+ssh://git@example.net/mine.git#abc"}, "node_modules/ws": {
            "version": "1.0.0", "link": True}}}))
        result, fake = self.run_fast()
        self.assertEqual((result.blocked, fake.calls), ([], []))
        self.assertIn("not vetted: package-lock.json mine (not from npm)", result.notes)

    def test_added_crate_at_a_removed_version_blocks(self):
        self.stage("Cargo.lock", cargo_lock(("serde", "1.0.0"), ("hijacked", "0.3.10")))
        result, fake = self.run_fast()
        self.assertEqual(self.blocking(result), ["crates.io:hijacked"])
        self.assertIn("has no hijacked 0.3.10", result.blocked[0].text)
        self.assertEqual(len(fake.calls), 1)          # the first release and the versions: one answer
        self.stage("Cargo.lock", cargo_lock(("serde", "1.0.0"), ("hijacked", "0.3.9")))
        self.assertEqual(self.run_fast()[0].hits, [])

    def test_known_malicious_from_osv_cache(self):
        osv = self.tmp / "osv"
        for ecosystem, entry in (("crates.io", {"id": "MAL-1", "affected": [{"package": {"name": "evil_crate"},
                                                                             "versions": ["1.0.0"]}]}),
                                 ("npm", {"id": "MAL-2", "affected": [{"package": {"name": "evilnpm"}}]}),
                                 ("PyPI", {"id": "MAL-3", "withdrawn": "2026-01-01", "affected": [
                                     {"package": {"name": "urllib3"}}]})):
            (osv / "osv-scalibr" / ecosystem).mkdir(parents=True)
            with zipfile.ZipFile(osv / "osv-scalibr" / ecosystem / "all.zip", "w") as archive:
                archive.writestr(f"{entry['id']}.json", json.dumps(entry))
                archive.writestr("RUSTSEC-1.json", json.dumps({"id": "RUSTSEC-1"}))
        self.stage("Cargo.lock", cargo_lock(("serde", "1.0.0"), ("evil-crate", "1.0.0")))
        self.stage("web/package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
            "": {}, "node_modules/evilnpm": {"version": "2.0.0"}, "node_modules/left-pad": {"version": "1.3.0"}}}))
        self.stage("uv.lock", uv_lock("requests", "urllib3"))
        for _ in range(2):   # the second run reads the index the first one wrote
            result = fast.run(self.repo, get=Fake(), now=NOW, sleep=lambda s: None, osv_cache=osv)
            self.assertEqual(sorted(self.blocking(result)), ["crates.io:evil-crate:MAL-1", "npm:evilnpm:MAL-2"])
            self.assertIn("MAL-1", result.blocked[0].text)
        # accepting the package is not accepting the malicious entry: that takes its own key (D-232)
        for key, blocked in (("npm:evilnpm", True), ("npm:evilnpm:MAL-2", False)):
            result = fast.run(self.repo, {key: "looked at"}, get=Fake(), now=NOW, sleep=lambda s: None, osv_cache=osv)
            self.assertEqual("npm:evilnpm:MAL-2" in self.blocking(result), blocked, key)
        self.assertEqual((osv / "mal-index" / "npm.json").stat().st_mode & 0o777, 0o600)
        shutil.rmtree(osv / "osv-scalibr" / "npm")
        result = fast.run(self.repo, get=Fake(), now=NOW, sleep=lambda s: None, osv_cache=osv)
        self.assertIn("not checked against OSV's malicious list: web/package-lock.json (no npm database cached; "
                      "`own floor` or `own sweep` fetches it, D-072)", result.notes)

    def test_known_malicious_from_datadog(self):
        cache = self.tmp / "datadog"
        for commit, fetched, npm in (("a" * 40, "2026-10-01T00:00:00Z", {"old-evil": None}),
                                     ("b" * 40, "2026-10-20T00:00:00Z", {"evilnpm": None, "hijacked": ["1.2.3"]})):
            (cache / commit).mkdir(parents=True)
            (cache / commit / "source.json").write_text(json.dumps({"commit": commit, "fetched": fetched}))
            (cache / commit / "npm.json").write_text(json.dumps(npm))
            (cache / commit / "pypi.json").write_text(json.dumps({"UrlLib3": None}))
        self.stage("web/package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
            "": {}, "node_modules/evilnpm": {"version": "9.9.9"}, "node_modules/hijacked": {"version": "1.2.4"},
            "node_modules/old-evil": {"version": "1.0.0"}, "node/node_modules/hijacked": {"version": "1.2.3"}}}))
        self.stage("uv.lock", uv_lock("requests", "urllib3"))
        result = fast.run(self.repo, get=Fake(), now=NOW, sleep=lambda s: None, datadog_cache=cache)
        # the newest fetch only (old-evil is in the older one); a listed version only; PyPI names compared normalized
        self.assertEqual(sorted(self.blocking(result)), ["npm:evilnpm:datadog", "npm:hijacked:datadog",
                                                          "pypi:urllib3:datadog"])
        self.assertEqual([h.text for h in result.blocked if h.key == "npm:hijacked:datadog"],
                         ["package: npm hijacked 1.2.3 is known malicious (Datadog dataset bbbbbbbbbbbb, fetched "
                          "2026-10-20)"])
        (cache / ("b" * 40) / "npm.json").write_text("[" * 100000)   # untrusted: deep nesting stops loudly
        with self.assertRaisesRegex(fast.FastError, "unreadable"):
            fast.run(self.repo, get=Fake(), now=NOW, sleep=lambda s: None, datadog_cache=cache)

    def go_env(self, **settings):
        """The Go settings a test names and no others: no GO* variable of the session's, and no go env file."""
        kept = {k: v for k, v in os.environ.items() if not k.startswith("GO")}
        return mock.patch.dict(os.environ, {**kept, "GOENV": "off", **settings}, clear=True)

    def test_go_sum_added_old_passes_young_missing_and_rehashed_block(self):
        self.stage("go.mod", "module example.com/toy\n\ngo 1.25\n")
        self.stage("go.sum", gosum(TOML, OLDMOD, FRESH, PSEUDO, NOSUCH, ("example.com/tampered", "v1.0.0", "h1:fake="))
                   + "example.com/modonly v1.0.0/go.mod h1:mod=\n")
        with self.go_env():
            result, fake = self.run_fast()
        self.assertEqual(sorted(self.blocking(result)), ["go:example.com/fresh", "go:example.com/nosuch",
                                                         "go:example.com/pseudo", "go:example.com/tampered"])
        texts = {h.key: h.text for h in result.blocked}
        self.assertEqual(texts["go:example.com/fresh"], "package: go 'example.com/fresh' first seen by Go's checksum "
                         "database under 14 days ago (record 1500; 2026-10-08 began at record 1000; D-168)")
        self.assertIn("is not Go's checksum database's", texts["go:example.com/tampered"])
        self.assertIn(SUMDB + "github.com/!burnt!sushi/toml@v1.4.0", fake.calls)   # case-encoded
        self.assertEqual([c for c in fake.calls if "modonly" in c], [])   # a go.mod-only line holds no code
        self.assertEqual([n for n in result.notes if "go.mod" in n], [])
        self.stage("go.sum", "example.com/x v1.0.0\n")
        with self.go_env(), self.assertRaisesRegex(fast.FastError, "cannot read a staged go.sum: line 1"):
            self.run_fast()

    def test_go_sum_answers_cached_a_second_pass_makes_no_call(self):
        self.stage("go.sum", gosum(TOML, OLDMOD))
        cache = {}
        with self.go_env():
            result, fake = self.run_fast(cache=cache)
            # toml, the mark (the index, the ghost, the day's first), oldmod, its list and its lowest version
            self.assertEqual((result.blocked, len(fake.calls)), ([], 7))
            result, fake = self.run_fast(cache=cache)
        self.assertEqual((result.blocked, result.lookups, fake.calls), ([], 0, []))

    def test_go_sum_changed_versions_must_exist_with_their_hash(self):
        self.write("go.sum", gosum(TOML))
        git(self.repo, "add", "go.sum")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "go")
        self.stage("go.sum", gosum(TOML, (TOML[0], "v1.4.1", "h1:toml141="), (TOML[0], "v1.5.0", "h1:toml150=")))
        with self.go_env():
            result, fake = self.run_fast()
        self.assertEqual(self.blocking(result), ["go:github.com/BurntSushi/toml"])
        self.assertIn("has no github.com/BurntSushi/toml v1.5.0", result.blocked[0].text)
        self.assertEqual(fake.calls, [SUMDB + "github.com/!burnt!sushi/toml@v1.4.1",
                                      SUMDB + "github.com/!burnt!sushi/toml@v1.5.0"])   # no age rule on a change
        self.stage("go.sum", gosum((TOML[0], TOML[1], "h1:edited=")))
        with self.go_env():
            result, _ = self.run_fast()
        self.assertIn("go.sum's hash of github.com/BurntSushi/toml v1.4.0 is not", result.blocked[0].text)

    def test_go_sum_known_malicious_private_and_accepted(self):
        osv = self.tmp / "osv"
        (osv / "osv-scalibr" / "Go").mkdir(parents=True)
        with zipfile.ZipFile(osv / "osv-scalibr" / "Go" / "all.zip", "w") as archive:   # OSV's form: a range only
            archive.writestr("MAL-2025-2545.json", json.dumps({"id": "MAL-2025-2545", "affected": [
                {"package": {"name": BOLT[0], "ecosystem": "Go"},
                 "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}))
        self.stage("go.sum", gosum(BOLT, ("corp.example/secret", "v1.0.0", "h1:corp=")))
        fake = Fake()
        with self.go_env(GOPRIVATE="corp.example"):
            result = fast.run(self.repo, get=fake, now=NOW, sleep=lambda s: None, osv_cache=osv)
        self.assertEqual(self.blocking(result), ["go:github.com/boltdb-go/bolt:MAL-2025-2545"])
        self.assertIn("go github.com/boltdb-go/bolt v1.3.1 is known malicious (MAL-2025-2545", result.blocked[0].text)
        self.assertIn("not vetted: go.sum go corp.example/secret (GOSUMDB=off, or private by GONOSUMDB or "
                      "GOPRIVATE; D-168)", result.notes)
        self.assertEqual([c for c in fake.calls if "corp.example" in c], [])
        fake = Fake()
        with self.go_env(GOSUMDB="off"):
            result = fast.run(self.repo, {"go:github.com/boltdb-go/bolt:MAL-2025-2545": "a test name"}, get=fake, now=NOW,
                              sleep=lambda s: None, osv_cache=osv)
        self.assertEqual((result.blocked, fake.calls, result.hits[0].accepted), ([], [], "a test name"))

    def test_pyproject_names_vetted_where_no_lockfile_holds_them(self):
        self.write("tool/pyproject.toml", '[project]\nname = "tool"\ndependencies = ["urllib3>=1"]\n')
        git(self.repo, "add", "tool/pyproject.toml")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "tool")
        self.stage("tool/pyproject.toml", PYPROJECT)
        result, fake = self.run_fast()
        self.assertEqual(sorted(self.blocking(result)), ["pypi:fresh-py", "pypi:reqeusts", "pypi:setuptols"])
        # urllib3 is in HEAD's manifest, requests in the root uv.lock (setUp), member a workspace member, tool itself
        self.assertEqual(sorted(fake.calls), [f"https://pypi.org/pypi/{n}/json" for n in ("fresh-py", "reqeusts",
                                                                                          "setuptols")])
        self.assertEqual([n for n in result.notes if n.startswith("not vetted")], [
            "not vetted: tool/pyproject.toml gitdep (its source is in tool.uv.sources)",
            "not vetted: tool/pyproject.toml local-thing (a direct reference)"])
        self.stage("tool/pyproject.toml", '[project]\nname = "tool"\ndependencies = ["urllib3>=2"]\n')   # a bump
        result, fake = self.run_fast()
        self.assertEqual((result.hits, fake.calls), ([], []))
        self.stage("pyproject.toml", '[project]\nname = "toy"\ndependencies = ["urllib3"]\n')
        self.stage("uv.lock", uv_lock("requests", "urllib3"))   # the lockfile adds it too: one lookup
        result, fake = self.run_fast()
        self.assertEqual((result.blocked, fake.calls), ([], ["https://pypi.org/pypi/urllib3/json"]))
        self.stage("pyproject.toml", "[project\n")
        with self.assertRaisesRegex(fast.FastError, "cannot read a staged pyproject.toml"):
            self.run_fast()

    def test_pyproject_names_against_the_malicious_and_top_name_lists(self):
        osv, lists = self.tmp / "osv", self.tmp / "names" / "20261023T000000Z"
        (osv / "osv-scalibr" / "PyPI").mkdir(parents=True)
        with zipfile.ZipFile(osv / "osv-scalibr" / "PyPI" / "all.zip", "w") as archive:
            archive.writestr("MAL-9.json", json.dumps({"id": "MAL-9", "affected": [{"package": {"name": "EvilPy"}}]}))
            archive.writestr("MAL-10.json", json.dumps({"id": "MAL-10", "affected": [
                {"package": {"name": "partly-evil"}, "versions": ["1.0"]}]}))
        lists.mkdir(parents=True)
        (lists / "source.json").write_text(json.dumps({"fetched": "2026-10-23T00:00:00Z"}))
        (lists / "pypi.json").write_text(json.dumps(["requests", "lxml", "urllib3"]))
        (lists / "npm.json").write_text(json.dumps(["lodash"]))
        self.stage("py/pyproject.toml", '[project]\nname = "p"\ndependencies = ["evilpy", "partly-evil", "liblxml3"]\n')
        result = fast.run(self.repo, get=Fake(), now=NOW, sleep=lambda s: None, osv_cache=osv,
                          lists_cache=lists.parent)
        self.assertEqual(sorted(self.blocking(result)), ["pypi:evilpy:MAL-9", "pypi:liblxml3"])
        [note] = [h.text for h in result.hits if not h.blocks]
        self.assertRegex(note, r"^package: pypi partly-evil: MAL-10 lists versions of it as malicious \(OSV database "
                         r"of [0-9-]{10}\); py/pyproject.toml pins none \(D-169\)$")

    def test_an_old_list_prints_its_age_only_when_read(self):
        osv, datadog = self.tmp / "osv", self.tmp / "datadog"
        (osv / "osv-scalibr" / "PyPI").mkdir(parents=True)
        with zipfile.ZipFile(osv / "osv-scalibr" / "PyPI" / "all.zip", "w") as archive:
            archive.writestr("MAL-3.json", json.dumps({"id": "MAL-3", "affected": [{"package": {"name": "x"}}]}))
        old = datetime.datetime(2026, 10, 1, 12, tzinfo=datetime.UTC).timestamp()
        os.utime(osv / "osv-scalibr" / "PyPI" / "all.zip", (old, old))
        for commit, fetched in (("a" * 40, "2026-10-01T00:00:00Z"), ("b" * 40, "2026-10-20T00:00:00Z")):
            (datadog / commit).mkdir(parents=True)
            (datadog / commit / "source.json").write_text(json.dumps({"commit": commit, "fetched": fetched}))
            (datadog / commit / "npm.json").write_text("{}")
            (datadog / commit / "pypi.json").write_text("{}")

        def notes():
            result = fast.run(self.repo, get=Fake(), now=NOW, sleep=lambda s: None, osv_cache=osv,
                              datadog_cache=datadog)
            return [n for n in result.notes if "D-170" in n]
        self.stage("README", "no lockfile staged\n")
        self.assertEqual(notes(), [])
        self.stage("uv.lock", uv_lock("requests", "urllib3"))
        # the newest Datadog fetch is 2 days old: only OSV's database, 21 days old, is named
        self.assertEqual(notes(), ["OSV's PyPI database is 21 days old (of 2026-10-01): `own fast --refresh` (D-170)"])
        shutil.rmtree(datadog / ("b" * 40))
        self.assertIn("Datadog's list is 21 days old (of 2026-10-01): `own fast --refresh` (D-170)", notes())

    def test_refresh_needs_every_ecosystem_loaded(self):
        seen = {}

        def run(argv, cwd, env, **kw):   # stands in for osv-scanner: no network in tests
            seen.update(files=sorted(a.rsplit("/", 1)[-1] for a in argv if a.startswith(str(cwd))), env=env)
            cache = pathlib.Path(env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"])
            (cache / "osv-scalibr" / "npm").mkdir(parents=True, exist_ok=True)
            (cache / "osv-scalibr" / "npm" / "all.zip").write_bytes(b"PK")
            loaded = "".join(f"Loaded {e} local db from {cache}/osv-scalibr/{e}/all.zip\n" for e in seen["want"])
            return subprocess.CompletedProcess(argv, 1, "{}", "Scanned x and found 1 package\n" + loaded)
        seen["want"] = fast.OSV_ECOSYSTEMS
        dates = fast.fetch_osv(self.tmp / "osv", run=run)
        self.assertEqual(seen["files"], ["Cargo.lock", "go.mod", "package-lock.json", "uv.lock"])
        self.assertNotIn(str(pathlib.Path.home()), seen["env"]["HOME"])   # the floor's empty environment
        self.assertEqual(list(dates), ["npm"])
        seen["want"] = ("crates.io", "PyPI", "Go")   # npm read but matched against nothing: the first live refresh
        with self.assertRaisesRegex(fast.FastError, "loaded no database for npm"):
            fast.fetch_osv(self.tmp / "osv", run=run)

    def test_cli_refresh_fetches_every_list(self):
        lists = {"fetched": "2026-11-07T00:00:00Z", "pypi": {"names": 15000, "last_update": "2026-11-01"},
                 "npm": {"names": 9000}}
        datadog = {"commit": "c" * 40, "files": {"npm": {"names": 5}, "pypi": {"names": 6}}}
        with mock.patch.object(fast, "fetch_lists", return_value=lists) as names, \
                mock.patch.object(fast, "fetch_datadog", return_value=datadog) as dd, \
                mock.patch.object(fast, "fetch_osv", return_value={"npm": "2026-11-07", "Go": "2026-11-07"}) as osv:
            code, text = self.fast_cli(self.repo, "--refresh")
        self.assertEqual((code, names.call_count, dd.call_count, osv.call_count), (0, 1, 1, 1))
        self.assertIn("fast: OSV databases: Go 2026-11-07, npm 2026-11-07", text)

    def test_lookalike_rule(self):
        rule = fast.Lookalikes(["requests", "lxml", "py", "normalize.css", "numpy", "@types/node"])
        self.assertEqual(rule.match("reqeusts"), ("one or two letters off", "requests"))   # a swap is one edit
        self.assertEqual(rule.match("normalise-css"), ("one or two letters off", "normalize.css"))   # two, 9+ chars
        self.assertEqual(rule.match("liblxml3"), ("an affix around", "lxml"))
        self.assertEqual(rule.match("definitely-not-requests"), ("a longer name around", "requests"))
        self.assertEqual(rule.match("numpy-utils"), ("a longer name around", "numpy"))
        self.assertIsNone(rule.match("requests"))           # a listed name is never its own look-alike
        self.assertIsNone(rule.match("async-mega-py"))      # `py` is too short to be a token (S18 RESULTS)
        self.assertIsNone(rule.match("lxmk"))               # one letter off, but under 5 characters
        self.assertEqual(rule.match("@typez/node"), ("one or two letters off", "@types/node"))
        self.assertIsNone(rule.match("@evil/node"))         # a scoped name is compared whole, never its bare part

    def test_lookalike_names_in_the_pass(self):
        lists = self.tmp / "names"
        (lists / "20261023T000000Z").mkdir(parents=True)
        (lists / "20261023T000000Z" / "source.json").write_text(json.dumps({"fetched": "2026-10-23T00:00:00Z"}))
        (lists / "20261023T000000Z" / "pypi.json").write_text(json.dumps(["requests", "lxml", "py", "urllib3"]))
        (lists / "20261023T000000Z" / "npm.json").write_text(json.dumps(["lodash", "left-pad"]))
        self.stage("uv.lock", uv_lock("definitely-not-requests", "liblxml3", "async-mega-py", "urllib3"))
        self.stage("package-lock.json", self.npm_lock(("lodahs", "1.0.0"), ("left-pad", "1.3.0")))
        result = fast.run(self.repo, get=Fake(), now=NOW, sleep=lambda s: None, lists_cache=lists)
        self.assertEqual(sorted(self.blocking(result)), ["npm:lodahs", "pypi:definitely-not-requests",
                                                         "pypi:liblxml3"])
        self.assertIn("package: npm lodahs looks like the top name lodash (one or two letters off; list fetched "
                      "2026-10-23, D-147)", [h.text for h in result.blocked])
        result = fast.run(self.repo, get=Fake(), now=NOW, sleep=lambda s: None, lists_cache=self.tmp / "none")
        self.assertEqual(result.blocked, [])
        self.assertIn("not checked for look-alike names: uv.lock (no top-name list fetched; `own fast --fetch-lists`, "
                      "D-147)", result.notes)
        (lists / "20261023T000000Z" / "npm.json").write_text("[" * 100000)   # untrusted: deep nesting stops loudly
        with self.assertRaisesRegex(fast.FastError, "unreadable"):
            fast.run(self.repo, get=Fake(), now=NOW, sleep=lambda s: None, lists_cache=lists)

    def test_fetch_lists_checks_the_tarball(self):
        top = "export const top = [\n" + "".join(f"  'pkg{i}',\n" for i in range(1200)) + "]\n"
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz") as tar:
            data = top.encode()
            info = tarfile.TarInfo("package/lib/top.js")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        tgz = archive.getvalue()
        integrity = "sha512-" + base64.b64encode(hashlib.sha512(tgz).digest()).decode()
        replies = {fast.NAME_LISTS[fast.PYPI]: json.dumps({"last_update": "2026-10-01", "rows": [
                       {"project": f"Py_Pkg.{i}"} for i in range(1500)]}).encode(),
                   fast.NAME_LISTS[fast.NPM]: json.dumps({"dist": {"tarball": "https://registry.npmjs.org/x.tgz",
                                                                   "integrity": integrity}}).encode(),
                   "https://registry.npmjs.org/x.tgz": tgz}
        cache = self.tmp / "names"
        with mock.patch.object(fast, "_get", lambda url: replies[url]), mock.patch.object(fast, "_now", lambda: NOW):
            source = fast.fetch_lists(cache)
        self.assertEqual((source[fast.PYPI]["names"], source[fast.NPM]["names"]), (1500, 1200))
        names, date = fast.name_list(cache, fast.PYPI)
        self.assertEqual((names[0], date), ("py-pkg-0", "2026-10-22"))   # PEP 503 names, in rank order
        self.assertEqual({p.stat().st_mode & 0o777 for p in next(cache.iterdir()).iterdir()}, {0o600})
        replies["https://registry.npmjs.org/x.tgz"] = tgz[:-5]
        with mock.patch.object(fast, "_get", lambda url: replies[url]), \
                self.assertRaisesRegex(fast.FastError, "integrity"):
            fast.fetch_lists(self.tmp / "other")
        for where in ("file:///etc/hostname", "http://registry.npmjs.org/x.tgz", "https://registry.npmjs.org.evil.example/x", 5, None):
            replies[fast.NAME_LISTS[fast.NPM]] = json.dumps({"dist": {"tarball": where, "integrity": integrity}}).encode()
            with self.subTest(where=where), mock.patch.object(fast, "_get", lambda url: replies[url]), \
                    self.assertRaisesRegex(fast.FastError, "not on npm's registry"):
                fast.fetch_lists(self.tmp / "other")
        self.assertFalse((self.tmp / "other").exists())   # nothing is written before every check passed

    def test_fetch_datadog_keeps_only_a_whole_file(self):
        sha = "c" * 40
        good = json.dumps({"evilnpm": None}).encode()
        blob = hashlib.sha1(b"blob %d\0" % len(good) + good).hexdigest()
        replies = {f"https://api.github.com/repos/{fast.DATADOG}": json.dumps({"default_branch": "main"}).encode(),
                   f"https://api.github.com/repos/{fast.DATADOG}/commits/main": json.dumps({"sha": sha}).encode()}
        for d in fast.DATADOG_DIRS:
            replies[f"https://api.github.com/repos/{fast.DATADOG}/contents/samples/{d}?ref={sha}"] = json.dumps(
                [{"name": "manifest.json", "type": "file", "size": len(good), "sha": blob}]).encode()
            replies[f"https://raw.githubusercontent.com/{fast.DATADOG}/{sha}/samples/{d}/manifest.json"] = good
        cache = self.tmp / "datadog"
        with mock.patch.object(fast, "_get", lambda url: replies[url]):
            source = fast.fetch_datadog(cache)
        self.assertEqual((source["commit"], source["files"]["npm"]["names"]), (sha, 1))
        self.assertEqual(sorted(p.name for p in (cache / sha).iterdir()), ["npm.json", "pypi.json", "source.json"])
        self.assertEqual({p.stat().st_mode & 0o777 for p in (cache / sha).iterdir()}, {0o600})
        cut = dict(replies)
        cut[f"https://raw.githubusercontent.com/{fast.DATADOG}/{sha}/samples/pypi/manifest.json"] = good[:-3]
        shutil.rmtree(cache)
        with mock.patch.object(fast, "_get", lambda url: cut[url]), \
                self.assertRaisesRegex(fast.FastError, "incomplete"):
            fast.fetch_datadog(cache)
        self.assertEqual(list(cache.iterdir()), [])   # nothing half-written is kept
        for listing in (b"5", b"null", b"{}", b"[5]", b"[{\"name\": \"manifest.json\"}]"):
            odd = {url: listing if "/contents/" in url else body for url, body in replies.items()}
            with self.subTest(listing=listing), mock.patch.object(fast, "_get", lambda url: odd[url]), \
                    self.assertRaisesRegex(fast.FastError, "no manifest.json listed"):
                fast.fetch_datadog(cache)

    def test_cli_exit_codes_and_accept(self):
        st_root = self.tmp / "store"

        def main(*args):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                    mock.patch.object(fast, "fetch", Fake()), mock.patch.object(fast, "_now", lambda: NOW):
                code = cli.main(["own", "fast", "--repo", str(self.repo), "--store", str(st_root), *args])
            return code, out.getvalue() + err.getvalue()

        self.stage("Cargo.lock", cargo_lock(("serde", "1.0.0"), ("fresh", "0.1.0")))
        code, text = main()
        self.assertEqual(code, 1)
        self.assertIn("BLOCKS", text)
        self.assertEqual(main("accept", "--package", "crates.io:fresh")[0], 2)    # no reason
        self.assertEqual(main("accept", "--package", "gems:fresh", "--reason", "x")[0], 2)
        self.assertEqual(main("accept", "--package", "npm:evilnpm", "--reason", "OSV withdrew it")[0], 0)   # D-131
        self.assertEqual(main("accept", "--package", "go:example.com/fresh", "--reason", "read it")[0], 0)   # D-168
        self.assertEqual(main("accept", "--package", "crates.io:fresh", "--reason", "read it")[0], 0)
        code, text = main()
        self.assertEqual(code, 0)
        self.assertIn("accepted (read it)", text)
        self.assertEqual((st_root / "fast_accept.jsonl").stat().st_mode & 0o777, 0o600)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["own", "fast", "--repo", str(self.tmp), "--store", str(st_root)]), 2)
        self.assertIn("not inside a git work tree", err.getvalue())

    def fast_cli(self, repo, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.object(fast, "fetch", Fake()), mock.patch.object(fast, "_now", lambda: NOW):
            code = cli.main(["own", "fast", "--repo", str(repo), "--store", str(self.tmp / "store"), *args])
        return code, out.getvalue() + err.getvalue()

    def test_a_secret_acceptance_holds_in_its_repo_for_its_lines_only(self):
        # D-165: before it, `config.py:aws-access-token` accepted anywhere passed in every repo, for any value.
        accept = ("accept", "--secret", "config.py:aws-access-token", "--reason", "synthetic test key")
        line = f'KEY = "{KEY}"\n'
        self.stage("config.py", line)
        self.assertEqual(self.fast_cli(self.repo)[0], 1)
        self.assertEqual(self.fast_cli(self.repo, *accept)[0], 0)
        code, text = self.fast_cli(self.repo)
        self.assertEqual(code, 0)
        self.assertIn("accepted (synthetic test key)", text)
        rows = (self.tmp / "store" / "fast_accept.jsonl").read_text()
        self.assertNotIn(KEY[4:], rows)
        tree = self.tmp / "wt"   # a linked worktree of the same repo shares its acceptances
        git(self.repo, "worktree", "add", "-q", "-b", "wt", str(tree))
        (tree / "config.py").write_text(line)
        git(tree, "add", "config.py")
        self.assertEqual(self.fast_cli(tree)[0], 0)
        other = self.tmp / "other"   # another repo with the same file and line does not
        git(self.tmp, "init", "-q", str(other))
        (other / "config.py").write_text(line)
        git(other, "add", "config.py")
        self.assertEqual(self.fast_cli(other)[0], 1)
        self.stage("config.py", f'KEY = "{"AKIA" + "M4X7QZ2RB5TNWV6K"}"\n')   # a new value in the accepted file
        self.assertEqual(self.fast_cli(self.repo)[0], 1)

    def test_a_legacy_secret_acceptance_notes_and_blocks(self):
        store_dir = self.tmp / "store"
        store_dir.mkdir(mode=0o700)
        (store_dir / "fast_accept.jsonl").write_text(json.dumps(
            {"kind": "secret", "key": "config.py:aws-access-token", "reason": "old", "when": "2026-11-03T02:39:26Z"})
            + "\n")
        self.stage("config.py", f'KEY = "{KEY}"\n')
        code, text = self.fast_cli(self.repo)
        self.assertEqual(code, 1)
        self.assertIn("from 2026-11-03 names no repo", text)

    def test_accepting_a_secret_needs_it_staged(self):
        code, text = self.fast_cli(self.repo, "accept", "--secret", "config.py:aws-access-token", "--reason", "x")
        self.assertEqual(code, 2)
        self.assertIn("nothing staged", text)
        self.assertFalse((self.tmp / "store" / "fast_accept.jsonl").exists())

    def test_each_pass_logs_its_counts_and_stats_sums_them(self):
        # D-166: one line per pass, counts only; `own fast stats` reads them back.
        log = self.tmp / "store" / "fast_runs.jsonl"
        self.stage("README", "toy 2\n")
        self.assertEqual(self.fast_cli(self.repo)[0], 0)
        self.stage("config.py", f'KEY = "{KEY}"\n')
        self.assertEqual(self.fast_cli(self.repo)[0], 1)
        with mock.patch.object(fast, "secrets", side_effect=fast.FastError("gitleaks exited 3: boom")):
            self.assertEqual(self.fast_cli(self.repo)[0], 2)
        rows = [json.loads(line) for line in log.read_text().splitlines()]
        self.assertEqual([r["exit"] for r in rows], [0, 1, 2])
        self.assertEqual((rows[1]["hits"], rows[1]["blocked"], rows[2]["error"]), ({"secrets": 1}, 1, "gitleaks"))
        self.assertNotIn("config.py", log.read_text())
        self.assertNotIn(KEY[4:], log.read_text())
        self.assertEqual(log.stat().st_mode & 0o777, 0o600)
        code, text = self.fast_cli(self.repo, "stats")
        self.assertEqual(code, 0)
        total = next(line for line in text.splitlines() if line.startswith("all "))
        self.assertEqual(total.split()[1:5], ["3", "1", "0", "1"])   # runs, blocked, accepted, exit 2
        self.assertTrue(total.endswith("gitleaks 1"))

    def test_cli_saves_the_cache_only_when_it_grew(self):
        st_root = self.tmp / "store"

        def main():
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                    mock.patch.object(fast, "fetch", Fake()), mock.patch.object(fast, "_now", lambda: NOW):
                return cli.main(["own", "fast", "--repo", str(self.repo), "--store", str(st_root)])

        self.stage("notes.txt", "no lockfile, no lookup\n")
        main()
        self.assertFalse((st_root / "fast_cache.json").exists())
        self.stage("Cargo.lock", cargo_lock(("serde", "1.0.0"), ("serde_json", "1.0.0")))   # an added crate
        main()
        cache = st_root / "fast_cache.json"
        before = cache.stat().st_mtime_ns
        self.assertTrue(json.loads(cache.read_text()))
        main()   # every answer is cached now
        self.assertEqual(cache.stat().st_mtime_ns, before)

    def test_the_standard_hook_call(self):
        # D-155: the call the standard's pre-commit hook makes, `-P -m fuguhiki own fast --repo .` with PYTHONPATH the
        # checkout alone, from a nested adopter's directory inside a linked worktree, with the index git hands it.
        root = pathlib.Path(__file__).resolve().parent.parent
        tree = self.tmp / "wt"
        git(self.repo, "worktree", "add", "-q", "-b", "wt", str(tree))
        (tree / "sub").mkdir()
        index = self.tmp / "commit-a-index"
        env = {"HOME": str(self.tmp), "PATH": "/usr/bin", "PYTHONPATH": str(root)}

        def hook(index_file=None):
            extra = {"GIT_INDEX_FILE": str(index_file)} if index_file else {}
            return subprocess.run([sys.executable, "-P", "-m", "fuguhiki", "own", "fast", "--repo", ".", "--store",
                                   str(self.tmp / "store")], cwd=tree / "sub", env={**env, **extra},
                                  capture_output=True, stdin=subprocess.DEVNULL).returncode

        (tree / "sub" / "notes.md").write_text("a doc line\n")
        git(tree, "add", "sub/notes.md")
        self.assertEqual(hook(), 0)
        (tree / "sub" / "conf.py").write_text(f'KEY = "{KEY}"\n')
        git(tree, "add", "sub/conf.py")
        self.assertEqual(hook(), 1)
        git(tree, "rm", "-q", "--cached", "sub/conf.py")
        self.assertEqual(hook(), 0)
        # `git commit -a`: the secret only in the temporary index, named by an absolute path
        subprocess.run(["git", "-C", str(tree), "add", "sub/conf.py"], check=True, capture_output=True,
                       env={**gitrange.git_env(), "GIT_INDEX_FILE": str(index)})
        self.assertEqual(hook(index), 1)


class Answers(unittest.TestCase):
    """D-252, D-253: what a registry answers has a limit in bytes and one in time, and counts only when it is whole."""

    def serve(self, body, says=None, chunked=False):
        class Here(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                self.close_connection = True
                self.send_response(200)
                self.send_header(*(("Transfer-Encoding", "chunked") if chunked else ("Content-Length", str(says or len(body)))))
                self.end_headers()
                with contextlib.suppress(OSError):   # the reader may have gone
                    self.wfile.write(b"%x\r\n%b\r\n" % (len(body), body) + (b"" if says else b"0\r\n\r\n") if chunked else body)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Here)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_address[1]}/x"

    def test_whole_too_large_and_cut_short(self):
        body = json.dumps({"a": "b" * 3_000_000}).encode()
        for chunked in (False, True):
            with self.subTest(chunked=chunked):
                url = self.serve(body, chunked=chunked)
                self.assertEqual(fast.fetch(url), (200, json.loads(body)))
                self.assertEqual(fast._get(url), body)
                with mock.patch.object(fast, "ANSWER_MAX", len(body)):
                    self.assertEqual(fast._get(url), body)
                with mock.patch.object(fast, "ANSWER_MAX", len(body) - 1):
                    for call in (fast.fetch, fast._get):
                        with self.assertRaisesRegex(fast.FastError, "more than 3,000,008 bytes"):
                            call(url)
                url = self.serve(b"[1]", says=9, chunked=chunked)
                for call in (fast.fetch, fast._get):
                    with self.assertRaisesRegex(fast.FastError, "no answer .*IncompleteRead"):
                        call(url)

    def raw(self, *answers):
        """The URL of a server that gives each connection the next of `answers`, then waits for the reader to go."""
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def run():
            for text in answers:
                with contextlib.suppress(OSError), listener.accept()[0] as conn:
                    conn.settimeout(20)
                    while not conn.recv(65536).endswith(b"\r\n\r\n"):
                        pass
                    conn.sendall(text)
                    conn.settimeout(1)   # a reader that waits for more is told that nothing comes
                    conn.recv(1)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 20)
        self.addCleanup(listener.shutdown, socket.SHUT_RDWR)   # wakes an accept() nobody came to
        return f"http://127.0.0.1:{listener.getsockname()[1]}"

    def test_no_part_of_an_answer_outlives_the_clock(self):   # D-253
        head = b"HTTP/1.1 200 OK\r\n"
        chunked = head + b"Transfer-Encoding: chunked\r\n\r\n"
        for part, text in (("status line", b"HTTP/1.1 2"), ("header", head + b"X-A: aaaa"), ("headers", head + b"X-A: a\r\n"),
                           ("body", head + b"Content-Length: 9\r\n\r\n[1"), ("body without a length", head + b"\r\n[1"),
                           ("size of a chunk", chunked + b"3;aaaa"), ("chunk", chunked + b"9\r\n[1"),
                           ("end of a chunk", chunked + b"3\r\n[1]"), ("next chunk", chunked + b"3\r\n[1]\r\n"),
                           ("line after the last chunk", chunked + b"3\r\n[1]\r\n0\r\nX-A: a"),
                           ("lines after the last chunk", chunked + b"3\r\n[1]\r\n0\r\nX-A: a\r\n")):
            for call, seconds in ((fast.fetch, 120), (fast._get, 300)):
                with self.subTest(part=part, call=call.__name__):
                    ticks = iter((0, seconds, seconds + 1))   # the start, the read that gets `text`, the one after it
                    clock = types.SimpleNamespace(monotonic=lambda: next(ticks))
                    url = self.raw(text)
                    with mock.patch.object(fast, "time", clock), \
                            self.assertRaisesRegex(fast.FastError, f"no answer .*not whole after {seconds} s"):
                        call(url)

    def test_a_redirect_is_not_read_and_stays_where_it_is(self):   # D-253
        def to(where):
            return b"HTTP/1.1 302 Found\r\nContent-Length: 1000000000000\r\nLocation: %b\r\n\r\nxxx" % where.encode()
        good = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n[1]"
        self.assertEqual(fast.fetch(self.raw(to("/other"), good)), (200, [1]))
        self.assertEqual(fast._get(self.raw(to("/other"), good)), b"[1]")
        with mock.patch.object(fast, "ANSWER_SECONDS", 10):   # one clock for all of them
            ticks = iter((0, 6, 12))
            url = self.raw(to("/other"), good)
            with mock.patch.object(fast, "time", types.SimpleNamespace(monotonic=lambda: next(ticks))), \
                    self.assertRaisesRegex(fast.FastError, "not whole after 10 s"):
                fast.fetch(url)
        port = self.serve(b"[1]").rsplit(":", 1)[1]
        for where in (f"http://127.0.0.1:{port}", f"http://localhost:{port}", f"https://127.0.0.1:{port}", f"ftp://127.0.0.1:{port}",
                      f"//127.0.0.1:{port}"):
            with self.subTest(where=where):
                for call in (fast.fetch, fast._get):
                    with self.assertRaisesRegex(fast.FastError, "no answer .*a redirect to another host"):
                        call(self.raw(to(where)))
        with warnings.catch_warnings(record=True) as seen:   # an answer left open warns
            warnings.simplefilter("always")
            with self.assertRaisesRegex(fast.FastError, "HTTP 302"):   # in a circle
                fast.fetch(self.raw(*[to("/x")] * 9))
            gc.collect()
        self.assertEqual([str(w.message) for w in seen], [])
        for where in ("file:///etc/hostname", "data:,1"):
            with self.subTest(where=where), self.assertRaisesRegex(fast.FastError, "HTTP 302"):
                fast.fetch(self.raw(to(where)))
        with self.assertRaisesRegex(urllib.error.URLError, "another host"):
            fast.Redirects().check("https://a.example/x", "http://a.example/x")

    def test_https_has_the_clock_too(self):
        seen = []

        def connect(connection):   # no TLS here: what counts is who reads the socket
            connection.sock, other = socket.socketpair()
            connection.sock.settimeout(1)
            seen.append(other)
        with mock.patch.object(http.client.HTTPSConnection, "connect", connect), mock.patch.object(fast, "ANSWER_SECONDS", -1), \
                self.assertRaisesRegex(fast.FastError, "not whole after -1 s"):
            fast.fetch("https://a.example/x")
        with seen.pop() as other:
            self.assertTrue(other.recv(9).startswith(b"GET /x"))

    def test_every_download_goes_through_one_function(self):
        for file in (pathlib.Path(fast.__file__).parent.parent).rglob("*.py"):
            text = file.read_text()
            self.assertEqual(text.count("build_opener("), file.name == "fast.py", file.name)
            for other in ("urlopen(", "HTTPSConnection(", "HTTPConnection(", "OpenerDirector", "urlretrieve"):
                self.assertNotIn(other, text, file.name)


class OddDates(unittest.TestCase):
    def test_what_is_no_date_is_not_kept(self):   # it would stop every later commit with this package
        for date in (5, "soon", ["2015-05-01"], {"a": 1}, "2015-05-01T00:00:00"):
            for registry, body in ((fast.CRATES, {"crate": {"created_at": date}}),
                                   (fast.NPM, {"time": {"created": date}, "versions": {"1.0": {}}}),
                                   (fast.PYPI, {"releases": {"1.0": [{"upload_time_iso_8601": date}]}})):
                with self.subTest(date=date, registry=registry):
                    reg = fast.Registry(lambda url: (200, body), {}, sleep=lambda s: None)
                    with self.assertRaises((TypeError, ValueError)):   # `lockfiles` names the package (D-240)
                        reg.first_release(registry, "a")
                    self.assertEqual(reg.cache, {})


class GoSum(unittest.TestCase):
    def test_two_hashes_of_one_version_are_none(self):   # D-232
        self.assertEqual(fast.go_sum("a v1 h1:x\na v1 h1:y\na v1 h1:x\nb v1 h1:z\nb v1 h1:z\n"),
                         {("a", "v1"): "", ("b", "v1"): "h1:z"})


class Lookups(unittest.TestCase):
    def test_go_settings_from_the_environment_then_the_go_env_file(self):
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-goenv-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "env").write_text("GOPRIVATE=corp.example,*.internal/team\nGOSUMDB=sum.golang.org\n")
        self.assertEqual(fast.go_settings({"GOENV": str(tmp / "env")}), ("sum.golang.org", "corp.example,*.internal/team"))
        self.assertEqual(fast.go_settings({"GOENV": str(tmp / "env"), "GONOSUMDB": "other.example"})[1], "other.example")
        self.assertEqual(fast.go_settings({"GOENV": "off"}), ("", ""))
        self.assertEqual(fast.go_settings({"XDG_CONFIG_HOME": str(tmp / "none")}), ("", ""))
        patterns = "corp.example,*.internal/team"
        self.assertEqual([fast._go_private(p, patterns) for p in (
            "corp.example/a/b", "corp.example", "corp.examples/a", "git.internal/team/x", "git.internal/other")],
            [True, True, False, True, False])


    def test_crates_calls_spaced_pypi_not(self):
        # The clock is read after each crates.io call and before the next one's wait.
        waits, clock = [], iter([0.0, 0.3, 1.0, 3.0, 3.0]).__next__
        reg = fast.Registry(Fake(), {}, sleep=waits.append, clock=clock)
        reg.first_release("crates.io", "serde_json")
        reg.first_release("crates.io", "fresh")       # 0.3 s after the first: waits the rest of the second
        reg.first_release("pypi", "urllib3")          # PyPI: no spacing
        reg.publishers("serde", "1.0.1")             # 2.0 s after the last: no wait
        self.assertEqual([round(w, 2) for w in waits], [0.7])

    def test_immutable_answers_cached_missing_names_not(self):
        cache, fake = {}, Fake()
        for _ in range(2):   # two passes sharing the store's cache
            reg = fast.Registry(fake, cache, sleep=lambda s: None)
            reg.first_release("crates.io", "serde_json")
            reg.publishers("serde", "1.0.1")
            self.assertIsNone(reg.first_release("crates.io", "serde-jsonn"))
        self.assertEqual(len(fake.calls), 4)          # 2 cached after the first round, the missing name asked again
        self.assertEqual(cache, {"crates.io:first:serde_json": OLD,
                                 "crates.io:publishers:serde:1.0.1": {"by": "dtolnay", "earlier": ["oli"]}})


class IndexEnv(unittest.TestCase):
    def test_relative_index_made_absolute(self):
        env = fast.git_env("/r", {"HOME": "/h", "PATH": "/usr/bin", "GIT_INDEX_FILE": ".git/next-index-1.lock"})
        self.assertEqual(env["GIT_INDEX_FILE"], "/r/.git/next-index-1.lock")
        self.assertNotIn("GIT_INDEX_FILE", fast.git_env("/r", {"HOME": "/h", "PATH": "/usr/bin"}))


if __name__ == "__main__":
    unittest.main()
