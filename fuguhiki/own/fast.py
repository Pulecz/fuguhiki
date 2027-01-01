"""The commit fast pass (T-029; D-060, D-124..D-126; S13 PASS): the staged index of the repo being committed, in
seconds, for llm_vibecoding_standard's pre-commit hook.

Three checks, nothing of the project run and nothing stored but the owner's acceptances:
- secrets: gitleaks over the staged diff, the project's own `.gitleaks.toml`, `.gitleaksignore` and `gitleaks:allow`
  switched off (`floor.gitleaks_command`, S13);
- shell: shellcheck over each staged script, written out of the index into scratch; an error blocks, a warning prints;
- packages: a staged `Cargo.lock`, `uv.lock`, `package-lock.json` (or npm's other name for it, `npm-shrinkwrap.json`) or
  `go.sum` against HEAD's; a package it adds is
  looked up on crates.io, PyPI or npm and blocks when the registry has no such name (npm: also its `0.0.1-security` placeholder,
  with or without a `.N` suffix, or no version left) or its first release is younger than MIN_AGE_DAYS, and a crates.io version it changes blocks when
  its publisher published no earlier version of that crate (D-124, D-125); an added package's staged version must
  exist on its registry (D-131), and so must an npm version it changes, since npm removes a compromised version and
  keeps the package (D-141, S15). A Go module a `go.sum` adds or changes must be in Go's checksum database with the
  staged hash, and an added one must have been first seen there MIN_AGE_DAYS ago, by its record number against the
  first record of that day, which index.golang.org names (D-168). A name a staged `pyproject.toml` adds that no
  `uv.lock` holds is looked up on PyPI as an added package with no version (D-169). Other lockfiles, known here or only
  named like one (D-300), and git or other
  registry sources, print "not vetted". crates.io is asked at most once a second, the answers that never change are
  cached in the store, and a commit needing more than CAP uncached lookups stops with exit 2 until `own fast --slow`
  fills the cache (D-127).
- known malicious: what a staged `Cargo.lock`, `uv.lock`, `package-lock.json`, `npm-shrinkwrap.json` or `go.sum` adds or
  changes is looked up, offline, in the `MAL-` entries of the floor's cached OSV databases, through an index rebuilt when a
  database changes (D-131),
  and in Datadog's malicious-packages names (npm, PyPI), fetched by hand with `own fast --fetch-datadog` (D-140).
- look-alike names: an npm or PyPI package a staged lockfile adds blocks when its name is one or two letters off, an
  affix around, or a longer name around one of its registry's top names, and is not one itself; the lists are
  fetched by hand with `own fast --fetch-lists` (D-147, spike S18).
A hit the owner accepted (`own fast accept`, D-126) prints as accepted and does not block. A package's acceptance
holds in every repo; a secret's holds only in the repo it was made in and for the staged lines it was made on (D-165).
Exit 0 pass, 1 blocked, 2 could not run.
"""
import base64
import dataclasses
import datetime
import fnmatch
import hashlib
import http.client
import io
import itertools
import json
import os
import pathlib
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import tomllib
import types
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from fuguhiki import __version__, cleanup, gitrange
from fuguhiki.own import floor

MIN_AGE_DAYS = 14
TIMEOUT = 5   # seconds for one read of the socket; ANSWER_SECONDS for an answer as a whole, its redirects included
ANSWER_SECONDS = 120
ANSWER_MAX = 64 * 1024 * 1024   # bytes; an npm packument carries every version's manifest
CRATES_GAP = 1.0   # seconds between crates.io calls: its crawler policy (D-127)
CAP = 20   # uncached lookups a commit may make; more needs `own fast --slow` once (D-127)
AGENT = f"fuguhiki/{__version__} (commit fast pass)"
CRATES = "crates.io"
PYPI = "pypi"
CRATES_SOURCES = ("registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/")
PYPI_SOURCE = "https://pypi.org/simple"
NPM = "npm"
NPM_REGISTRY = "https://registry.npmjs.org/"
NPM_PLACEHOLDER = re.compile(r"0\.0\.1-security(\.\d+)?")   # what npm leaves of a package it removed as malware
                                                            # (S15; the `.N` forms in 16 of S17's 21, journal 0069)
GO = "go"
GO_SUMDB = "https://sum.golang.org/"     # the checksum database: a version's record number and hashes (D-168)
GO_PROXY = "https://proxy.golang.org/"   # the module mirror: a module's tagged versions
GO_INDEX = "https://index.golang.org/"   # the mirror's index: the versions it first saw since a time
GO_HOSTS = (GO_SUMDB, GO_PROXY, GO_INDEX)
VETTED = {"Cargo.lock": CRATES, "uv.lock": PYPI, "package-lock.json": NPM, "npm-shrinkwrap.json": NPM, "go.sum": GO}
MANIFESTS = {"pyproject.toml": PYPI}   # names a manifest adds, vetted when no lockfile beside it holds them (D-169)
MALICIOUS = {"Cargo.lock": ("crates.io", CRATES), "uv.lock": ("PyPI", PYPI), "package-lock.json": ("npm", NPM),
             "npm-shrinkwrap.json": ("npm", NPM), "go.sum": ("Go", GO)}
DATADOG = "DataDog/malicious-software-packages-dataset"
DATADOG_DIRS = {"npm": NPM, "pypi": PYPI}   # the dataset's directory: registry (D-139, D-140)
NAME_LISTS = {PYPI: "https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json",
              NPM: "https://registry.npmjs.org/npm-high-impact/1.13.0"}   # the top names (D-147)
LOOKALIKE_PREFIXES = ("lib", "py", "python-", "node-", "js-")
LOOKALIKE_SUFFIXES = ("-js", "js", "-py", "py", "-python", "-node", "-lib", "lib")
TOKEN_TOP = 1000   # T3 compares with a list's first 1,000 names (S18)
LIST_AGE_DAYS = 7  # a list the pass reads older than this prints a note naming `own fast --refresh` (D-170)
TOKEN_MIN = 4      # ... of at least 4 characters: `py` as a token blocked 2 of the owner's names (S18 RESULTS)


class FastError(RuntimeError):
    """The pass could not run: not a repo, a tool missing, a registry with no answer, a lockfile it cannot read."""


@dataclasses.dataclass
class Hit:
    check: str          # secrets | shell | package | malicious
    key: str            # what an acceptance names: FILE:RULE for a secret, REGISTRY:NAME for a package, and for a known
                        # malicious one also the list's entry (D-232): accepting a young name says nothing about malware
    text: str           # one line for the terminal; never a secret's value
    blocks: bool = True
    accepted: str = ""  # the acceptance's reason, when the owner accepted it
    value: str = ""     # a secret's fingerprint: sha256 of its staged lines, 16 hex digits (D-165); never the value


@dataclasses.dataclass
class Result:
    hits: list = dataclasses.field(default_factory=list)
    notes: list = dataclasses.field(default_factory=list)
    times: dict = dataclasses.field(default_factory=dict)
    lookups: int = 0
    repo: str = ""      # the work tree's top, for the run log (D-166)

    @property
    def blocked(self):
        return [h for h in self.hits if h.blocks and not h.accepted]


def git_env(top, environ=None):
    """git's clean environment (D-038) plus the index git handed the hook: during `git commit -a` or a commit of named
    paths, GIT_INDEX_FILE names a temporary index, relative to the top of the work tree."""
    environ = os.environ if environ is None else environ
    env = gitrange.git_env()
    index = environ.get("GIT_INDEX_FILE")
    if index:
        env["GIT_INDEX_FILE"] = str(pathlib.Path(top, index)) if not os.path.isabs(index) else index
    return env


def _git(top, env, *args, check=True):
    result = subprocess.run(["git", "-C", str(top), *args], env=env, capture_output=True, stdin=subprocess.DEVNULL,
                            check=False)
    if check and result.returncode != 0:
        tail = result.stderr.decode(errors="backslashreplace").strip().splitlines()[-1:] or [""]
        raise FastError(f"git {args[0]} exited {result.returncode}: {tail[0]}")
    return result


LINK_MODE = b"120000"
MODULE_MODE = b"160000"   # a submodule: a commit of another repo, no content here


def staged(top, env):
    """(base, paths, links): what the index adds or changes against HEAD (or against nothing before the first commit),
    deletions left out, symbolic links apart: a link's blob is its target's path, never content of its own, and the
    target is checked when it is staged itself (D-213)."""
    base = "HEAD" if _git(top, env, "rev-parse", "--verify", "-q", "HEAD", check=False).returncode == 0 else \
        _git(top, env, "hash-object", "-t", "tree", "/dev/null").stdout.decode().strip()
    out = _git(top, env, "diff", "--cached", gitrange.EVERY_PATH, "--raw", "-z", "--no-renames", "--no-ext-diff",
               "--no-textconv", "--diff-filter=d", base).stdout
    fields = out.split(b"\0")
    if fields and fields[-1] == b"":
        fields.pop()
    if len(fields) % 2:
        raise FastError("git diff --raw printed an entry without its path")
    paths, links = [], []
    for header, path in zip(fields[0::2], fields[1::2]):
        modes = header.lstrip(b":").split(b" ")
        if len(modes) < 2 or not header.startswith(b":"):
            raise FastError(f"git diff --raw printed an unexpected entry: {header[:60]!r}")
        if modes[1] != MODULE_MODE:
            (links if modes[1] == LINK_MODE else paths).append(path.decode("utf-8", "surrogateescape"))
    return base, paths, links


def not_vetted(name):
    """Whether a file of this name pins packages that no check here looks up (D-125, D-300). go.mod's are in go.sum."""
    return name not in VETTED and name != "go.mod" and (name in floor.LOCKFILES or floor.other_lockfile(name))


def linked_lockfiles(links):
    """A hit for each staged link with a lockfile's or a manifest's name: the package manager follows it, and its target
    is checked under the target's own name, which names no registry (D-235)."""
    named = {rel: VETTED.get(name) or MANIFESTS.get(name) for rel in links for name in [pathlib.PurePosixPath(rel).name]}
    return [Hit("package", f"{registry}:{rel}", f"package: {rel} is a link: what it installs is not checked")
            for rel, registry in named.items() if registry]


def _blob(top, env, spec):
    result = _git(top, env, "cat-file", "blob", spec, check=False)
    return result.stdout if result.returncode == 0 else None


def _is_link(top, env, rel, rev=None):
    """Whether `rel` is a symbolic link at the commit `rev`, or in the index. Its blob is then its target's name, and a target can
    be called like the text of a lockfile (D-302)."""
    listing = ("ls-tree", "-z", "--full-tree", rev) if rev else ("ls-files", "-s", "-z")
    return _git(top, dict(env, GIT_LITERAL_PATHSPECS="1"), *listing, "--", rel).stdout.startswith(LINK_MODE)


def _old_text(top, env, base, rel):
    """What the file `rel` holds at HEAD; "" when it is not there or a link."""
    if base != "HEAD" or _is_link(top, env, rel, base):
        return ""
    return (_blob(top, env, f"{base}:{rel}") or b"").decode("utf-8", "replace")


def _staged_blob(top, env, rel):
    """The staged content of `rel`, a path the index lists: one that cannot be read stops the pass, never counts as
    empty. The stage is always named: git reads `:1:x/Cargo.lock` as stage 1 of `x/Cargo.lock`, not as the file in a
    directory called `1:x` (D-232). A submodule has no blob here."""
    found = _blob(top, env, f":0:{rel}")
    if found is None:
        raise FastError(f"git cannot read the staged {rel}")
    return found


ERROR_KINDS = (("cap", ("registry lookups needed",)), ("registry", ("HTTP ", "no answer")),
               ("gitleaks", ("gitleaks",)), ("shellcheck", ("shellcheck",)),
               ("lockfile", ("lockfile", "package-lock.json")),
               ("lists", ("OSV", "Datadog", "top-name", "npm-high-impact", "manifest")),
               ("git", ("git ", "git work tree")))


def error_kind(message):
    """What stopped a pass with exit 2, as the run log counts it (D-166): the first kind whose words the message
    holds, else `other`."""
    return next((kind for kind, words in ERROR_KINDS if any(w in message for w in words)), "other")


def _top(repo):
    result = _git(repo, gitrange.git_env(), "rev-parse", "--show-toplevel", check=False)
    if result.returncode != 0:
        raise FastError(f"{repo} is not inside a git work tree")
    return pathlib.Path(result.stdout.decode().strip())


def repo_id(top, env):
    """What a secret's acceptance is scoped to (D-165): the repo's common git directory, the same from every linked
    worktree of it; a moved repo asks for its acceptances again."""
    common = _git(top, env, "rev-parse", "--path-format=absolute", "--git-common-dir").stdout.decode().strip()
    return str(pathlib.Path(common).resolve())


# --- secrets -------------------------------------------------------------------------------------------------------

def secrets(top, env, scratch):
    if not shutil.which("gitleaks", path=str(floor.BIN)):
        raise FastError("gitleaks is not installed (/usr/bin/gitleaks)")
    report = scratch / "gitleaks.json"
    argv, cwd, located = floor.gitleaks_command(top, scratch, report, "--pre-commit", "--staged")
    home = scratch / "home"
    home.mkdir(exist_ok=True)
    run_env = dict(env, HOME=str(home), PATH="/usr/bin", **located)
    result = subprocess.run(argv, cwd=cwd, env=run_env, capture_output=True, text=True, stdin=subprocess.DEVNULL,
                            timeout=120, check=False)
    try:
        leaks = json.loads(report.read_text()) if report.exists() else None
    except (ValueError, RecursionError):
        leaks = None
    if result.returncode not in (0, 1) or not isinstance(leaks, list):
        tail = (result.stderr or "").strip().splitlines()[-1:] or [""]
        raise FastError(f"gitleaks exited {result.returncode}: {tail[0][:200]}")
    blobs = {}
    return [Hit("secrets", f"{leak.get('File', '')}:{leak.get('RuleID', '')}",
                f"secret: {leak.get('File', '')} line {leak.get('StartLine')}, {leak.get('RuleID')} (value redacted)",
                value=_fingerprint(top, env, leak, blobs))
            for leak in leaks]


def _fingerprint(top, env, leak, blobs):
    """sha256 of the leak's lines as staged, 16 hex digits: the report stays redacted, and a new value on the same
    file and rule is a new hit (D-165). "" when the lines cannot be read, which no acceptance matches."""
    path = leak.get("File", "")
    if path not in blobs:
        blobs[path] = (_blob(top, env, ":0:" + path) or b"").splitlines()
    start = int(leak.get("StartLine") or 0)
    end = max(int(leak.get("EndLine") or start), start)
    text = b"\n".join(blobs[path][max(start - 1, 0):end]) if start > 0 else b""
    return hashlib.sha256(text).hexdigest()[:16] if text.strip() else ""


def staged_secrets(repo):
    """(the repo's id, the secret hits of its staged index), for `own fast accept --secret` (D-165)."""
    top = _top(repo)
    env = git_env(top)
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-fast-"))
    try:
        return repo_id(top, env), secrets(top, env, scratch)
    finally:
        cleanup.remove_tree(scratch)


# --- shell ---------------------------------------------------------------------------------------------------------

def shell(top, env, paths, scratch):
    tree = scratch / "index"
    scripts = []
    for rel in paths:
        if not floor.safe_path(rel):   # git itself keeps such a name out of the index
            raise FastError(f"the staged path {rel} would be written outside the scratch directory")
        data = _staged_blob(top, env, rel)
        target = tree / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        if floor._is_shell(tree, rel):
            scripts.append(rel)
    if not scripts:
        return []
    if not shutil.which("shellcheck", path=str(floor.BIN)):
        raise FastError("shellcheck is not installed (/usr/bin/shellcheck; on Arch the shellcheck package, or the "
                        "AUR's shellcheck-bin without the haskell libraries, D-215) and a script is staged")
    result = subprocess.run([str(floor.BIN / "shellcheck"), "--norc", "-f", "json", "--", *scripts], cwd=tree,
                            env={"HOME": str(scratch), "PATH": "/usr/bin", "LANG": "C.UTF-8"}, capture_output=True,
                            text=True, stdin=subprocess.DEVNULL, timeout=120, check=False)
    try:
        comments = json.loads(result.stdout or "[]")
    except (ValueError, RecursionError):
        comments = None
    if result.returncode not in (0, 1) or not isinstance(comments, list):
        raise FastError(f"shellcheck exited {result.returncode}")
    return [Hit("shell", f"{c.get('file')}:SC{c.get('code')}",
                f"shell {c['level']}: {c.get('file')} line {c.get('line')}, SC{c.get('code')}: {c.get('message', '')}",
                blocks=c["level"] == "error")
            for c in comments if c.get("level") in ("error", "warning")]


# --- packages ------------------------------------------------------------------------------------------------------

class TooLarge(ValueError):
    """A registry's answer over its limit."""


class _Clocked(io.RawIOBase):
    """The bytes of one connection, and no read of them once `seconds` from `start` are over (D-253)."""

    def __init__(self, sock, start, seconds):
        super().__init__()
        self.raw, self.start, self.seconds = sock.makefile("rb", buffering=0), start, seconds

    def readable(self):
        return True

    def readinto(self, buffer):
        if time.monotonic() - self.start > self.seconds:
            raise TimeoutError(f"not whole after {self.seconds} s")
        return self.raw.readinto(buffer)

    def close(self):
        self.raw.close()
        super().close()


class _ClockedHTTP(urllib.request.HTTPSHandler, urllib.request.HTTPHandler):
    """http.client reads the headers, the size of each chunk and the lines after the last one by itself, as many reads of
    the socket as they take, so the clock is put under it: every byte of every answer comes through _Clocked."""

    def __init__(self, seconds):
        super().__init__()
        self.start, self.seconds = time.monotonic(), seconds

    def _connection(self, kind):
        def connect(host, **options):
            connection = kind(host, **options)
            connection.response_class = self._response
            return connection
        return connect

    def _response(self, sock, *args, **options):
        reader = io.BufferedReader(_Clocked(sock, self.start, self.seconds))
        return http.client.HTTPResponse(types.SimpleNamespace(makefile=lambda mode: reader), *args, **options)

    def http_open(self, req):
        return self.do_open(self._connection(http.client.HTTPConnection), req)

    def https_open(self, req):
        return self.do_open(self._connection(http.client.HTTPSConnection), req, context=self._context)


class Redirects(urllib.request.HTTPRedirectHandler):
    """A redirect stays on the scheme and host it came from, and its own body is not read: urllib reads all of it
    before it goes on, however much that is (D-253)."""

    def check(self, old, new):
        if urllib.parse.urlsplit(new)[:2] != urllib.parse.urlsplit(old)[:2]:
            raise urllib.error.URLError("a redirect to another host")

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.check(req.full_url, newurl)
        fp.close()
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def answer(request, timeout, limit, seconds, redirects=Redirects):
    """(status, body) of one GET; every download goes through here (D-252, D-253). More than `limit` bytes raise TooLarge,
    an answer that ends early an IncompleteRead, and one that is not whole after `seconds` a TimeoutError, redirects
    included: `timeout` is for one read of the socket, so an answer in drops would hold a commit for as long as it likes."""
    opener = urllib.request.build_opener(_ClockedHTTP(seconds), redirects)
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        exc.close()   # its body is nothing anyone reads
        raise
    with response:
        body = bytearray()   # one object, however small the drops are (D-248)
        while part := response.read1(1 << 20):
            body += part
            if len(body) > limit:
                raise TooLarge(f"more than {limit:,} bytes")
        if response.length:   # what Content-Length promised and did not come
            raise http.client.IncompleteRead(bytes(body), response.length)
        return response.status, bytes(body)


def fetch(url):
    """One registry GET (D-125): (status, parsed JSON or None); Go's hosts answer text, returned as text (D-168). A 404
    is an answer (from Go's hosts a 410 too); no answer raises FastError."""
    go = url.startswith(GO_HOSTS)
    request = urllib.request.Request(url, headers={"User-Agent": AGENT,
                                                   "Accept": "text/plain" if go else "application/json"})
    try:
        status, body = answer(request, TIMEOUT, ANSWER_MAX, ANSWER_SECONDS)
        return status, body.decode("utf-8", "replace") if go else json.loads(body)
    except urllib.error.HTTPError as exc:
        if exc.code == 404 or go and exc.code == 410:
            return exc.code, None
        raise FastError(f"{url}: HTTP {exc.code}") from None
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError, RecursionError) as exc:
        raise FastError(f"{url}: no answer ({exc})") from None


def _npm_entries(text, each):
    """Calls each(name, entry) for every installed package of a package-lock.json: `packages` (lockfileVersion 2 and 3)
    and `dependencies` (1 and 2), nested ones too; a client reads one of the two, so both count (D-235). A link (a
    workspace member) is left out. `dependencies` writes a source that is no version into `version`."""
    try:
        data = json.loads(text) if text.strip() else {}
        if not isinstance(data, dict):
            return
        listed = data.get("packages")
        if listed is not None and not isinstance(listed, dict):
            raise ValueError("`packages` is not a table")
        for path, pkg in (listed or {}).items():
            if path and isinstance(pkg, dict) and not pkg.get("link"):
                name = pkg.get("name")
                each(name if isinstance(name, str) else path.rsplit("node_modules/", 1)[-1], pkg)

        def walk(deps):
            for name, pkg in deps.items() if isinstance(deps, dict) else ():
                if isinstance(pkg, dict):
                    version = pkg.get("version")   # `npm:real@1.0` under an alias
                    alias = re.fullmatch(r"npm:(.+)@([^@]+)", version) if isinstance(version, str) else None
                    if alias:
                        each(alias[1], dict(pkg, version=alias[2]))
                    elif isinstance(version, str) and re.search(r"[:/]", version):
                        # a workspace member or a folder of this disk is left out, an archive is not (D-236)
                        if not NPM_FOLDER.match(version) or pkg.get("resolved") is not None:
                            each(name, dict(pkg, version=None, resolved=version))
                    else:
                        each(name, pkg)
                    walk(pkg.get("dependencies"))
        walk(data.get("dependencies"))
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise FastError(f"cannot read a staged npm lockfile: {exc}") from None


def _npm_sources(text):
    """packages() for a package-lock.json: an entry `resolved` from the npm registry (or with no `resolved`, npm's
    default) counts as npm's; a git, file or other URL, or an entry with no version, as elsewhere."""
    found, elsewhere = {}, set()

    def add(name, pkg):
        resolved, version = pkg.get("resolved"), pkg.get("version")
        if isinstance(version, str) and (resolved is None or isinstance(resolved, str)
                                         and resolved.startswith(NPM_REGISTRY)):
            found.setdefault(name, set()).add(version)
        elif resolved is not None or isinstance(version, str):
            elsewhere.add(name)
    _npm_entries(text, add)
    return found, elsewhere


PYPI_FILES = "https://files.pythonhosted.org/packages/"


def _npm_tarball(name, version):
    return f"{NPM_REGISTRY}{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"


PEP440 = re.compile(r"v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|beta|preview|pre|rc|a|b|c)[-_.]?(\d*))?"
                    r"(?:-(\d+)|([-_.]?(?:post|rev|r))[-_.]?(\d*))?([-_.]?dev[-_.]?(\d*))?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?")
SDISTS = (".tar.gz", ".zip", ".tar.bz2", ".tgz", ".tar.xz", ".tar.Z", ".tar")


def _version(text):
    """A PyPI version in one spelling per version (PEP 440: `2.0-beta1` is `2.0b1`, `1.0` is `1.0.0`), or the text."""
    text = text.strip().lower()
    match = PEP440.fullmatch(text) if len(text) < 200 else None
    if not match:
        return text
    epoch, release, pre, pre_n, dash, post, post_n, dev, dev_n, local = match.groups()
    numbers = [n.lstrip("0") or "0" for n in release.split(".")]
    while len(numbers) > 1 and numbers[-1] == "0":
        numbers.pop()
    pre = {"alpha": "a", "beta": "b", "preview": "rc", "pre": "rc", "c": "rc"}.get(pre, pre)
    return tuple(str(part) for part in (
        (epoch or "0").lstrip("0"), ".".join(numbers), pre, pre and (pre_n.lstrip("0") or "0"),
        (dash or post_n or "0").lstrip("0") if dash or post else None, dev and (dev_n.lstrip("0") or "0"),
        local and re.sub(r"[-_.]", ".", local)))


def _is_pypi_file(file, name, version):
    """Whether a file on PyPI is one of `name` at `version`. A wheel's first two fields are its project and version; an
    sdist's name may hold a `-` of its own, so every place to part it is tried, and both halves must match whole: as a
    prefix, `requests_2_32_3-1.0.tar.gz` of another project reads as `requests` 2.32.3 (D-235)."""
    if len(file) > 255:   # no file system holds it, and the places to part it grow with its length (D-236)
        return False
    if file.endswith(".whl"):
        parts = file.split("-")
        halves = [parts[:2]] if len(parts) in (5, 6) else []
    else:
        stem = next((file.removesuffix(end) for end in SDISTS if file.endswith(end)), "")
        halves = [(stem[:i], stem[i + 1:]) for i, c in enumerate(stem) if c == "-"]
    return any(_normal(PYPI, project) == _normal(PYPI, name) and _version(of) == _version(version)
               for project, of in halves)


WEB = re.compile(r"\s*https?:", re.I)
# a file on PyPI and nothing after its name: behind a `?` or a `#` another name would be the one that is checked (D-236)
PYPI_FILE = re.compile(re.escape(PYPI_FILES) + r"(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)+((?:[A-Za-z0-9._+!-]|%2[Bb1])+)")
NPM_FOLDER = re.compile(r"file:(?!.*\.(?:tgz|tar\.gz|tar)\Z)", re.I | re.S)   # npm takes any other `file:` for a folder


def file_urls(registry, text):
    """{(name, version, URL)} of each npm or PyPI package whose file the lockfile fetches from somewhere other than that
    package's own place on its registry (D-232). npm and uv install what the URL gives: `lodash` `resolved` to another
    package's tarball installs the other one, under a name every check here has vetted. npm's tarball URL is fixed by
    name and version; PyPI's holds a hash, so there the host and the file's name decide. A file from any other web
    address is one too (D-235). Of the npm and PyPI files in the owner's lockfiles on 2026-12-22, none is a hit."""
    found = set()
    if registry == NPM:
        def check(name, pkg):
            url = pkg.get("resolved")
            if isinstance(url, str) and WEB.match(url) and \
                    urllib.parse.unquote(url) != _npm_tarball(name, pkg.get("version")):
                found.add((name, str(pkg.get("version")), url))
        _npm_entries(text, check)
    elif registry == PYPI:
        for pkg in _toml_packages(text):
            source, name, version = pkg.get("source"), str(pkg.get("name")), str(pkg.get("version"))
            if isinstance(source, dict) and "url" in source:   # an archive from a web address of its own
                found.add((name, version, str(source["url"])))
            if not isinstance(source, dict) or source.get("registry") != PYPI_SOURCE:
                continue
            wheels = pkg.get("wheels") if isinstance(pkg.get("wheels"), list) else []
            for file in [pkg.get("sdist"), *wheels]:
                url = file.get("url") if isinstance(file, dict) else None
                if file is None:
                    continue
                match = PYPI_FILE.fullmatch(str(url))
                if not match or not _is_pypi_file(urllib.parse.unquote(match[1]), name, version):
                    found.add((name, version, str(url)))
    return found


def locked_key(registry, name, version):
    """What `locked_files` files a package under: PyPI has several spellings of one name and of one version (D-239)."""
    return (_normal(PYPI, name), _version(version)) if registry == PYPI else (name, version)


def locked_files(registry, text):
    """{locked_key(...): [(URL, hash)]} a lockfile pins for each npm or PyPI package: npm's `integrity`, uv's
    `sha256:...` of each file. A PyPI version that is listed twice, from two sources, reads as none: which one uv
    installs is not known here (D-238). So does one with a file that has no URL or no hash (D-239)."""
    found, seen = {}, set()
    if registry == NPM:
        def add(name, pkg):
            if isinstance(pkg.get("integrity"), str):
                found.setdefault((name, str(pkg.get("version"))), []).append((str(pkg.get("resolved") or ""), pkg["integrity"]))
        _npm_entries(text, add)
    elif registry == PYPI:
        for pkg in _toml_packages(text):
            wheels = pkg.get("wheels") if isinstance(pkg.get("wheels"), list) else []
            files = [f if isinstance(f, dict) else {} for f in ([pkg["sdist"]] if "sdist" in pkg else []) + wheels]
            whole = all(isinstance(f.get("url"), str) and isinstance(f.get("hash"), str) for f in files)
            key = locked_key(PYPI, str(pkg.get("name")), str(pkg.get("version")))
            found[key] = [(f["url"], f["hash"]) for f in files] if whole and key not in seen else []
            seen.add(key)
    return {key: files for key, files in found.items() if files}


def _toml_packages(text):
    """Each table of a Cargo.lock or a uv.lock that names a package, under whatever key it stands: uv takes `distribution`
    for `package` too, and cargo the `[root]` of an old file (D-300)."""
    try:
        data = tomllib.loads(text) if text else {}
    except (tomllib.TOMLDecodeError, RecursionError) as exc:
        raise FastError(f"cannot read a staged lockfile: {exc}") from None
    tables = [table for value in data.values() for table in (value if isinstance(value, list) else [value])]
    return [table for table in tables if isinstance(table, dict) and "name" in table]


def go_sum(text):
    """{(module path, version): hash} of a go.sum's lines that hash a module's zip; a line whose version ends in
    `/go.mod` hashes only the module's go.mod, which holds no code (go.dev/ref/mod), and is left out (D-168). Two hashes
    of one version read as none: the go command stops at the first that differs, and here either could be the one that
    is checked (D-232)."""
    found = {}
    for number, line in enumerate(text.splitlines(), 1):
        fields = line.split()
        if not fields:
            continue
        if len(fields) != 3 or ":" not in fields[2]:
            raise FastError(f"cannot read a staged go.sum: line {number} is not `path version hash`")
        path, version, digest = fields
        if not version.endswith("/go.mod"):
            found[path, version] = digest if found.get((path, version), digest) == digest else ""
    return found


LOCAL_SOURCES = {"editable", "virtual", "path", "directory", "subdirectory"}   # uv's sources on this disk


def packages(registry, text):
    """{name: {version, ...}} of the lockfile's packages from `registry`, and the names from anywhere else (a git
    source, another registry, a URL). Local packages (a workspace member, an editable or path source) are neither."""
    if registry == NPM:
        return _npm_sources(text)
    if registry == GO:
        found = {}
        for path, version in go_sum(text):
            found.setdefault(path, set()).add(version)
        return found, set()
    found, elsewhere = {}, set()
    for pkg in _toml_packages(text):
        if not isinstance(pkg.get("name"), str):
            continue
        name, source = pkg["name"], pkg.get("source")
        if registry == CRATES:
            if source is None:
                continue
            here = source in CRATES_SOURCES
        else:
            if isinstance(source, dict) and source and set(source) <= LOCAL_SOURCES:
                continue
            source = source if isinstance(source, dict) else {}
            here = source.get("registry") == PYPI_SOURCE
        if here:
            found.setdefault(name, set()).add(str(pkg.get("version")))
        else:
            elsewhere.add(name)
    return found, elsewhere


def _age_days(stamp, now):
    when = datetime.datetime.fromisoformat(stamp)
    return (now - when).total_seconds() / 86400


def _quote(name):
    return urllib.parse.quote(name, safe="")


def _go_escape(text):
    """A module path or version as the GOPROXY protocol spells it in a URL: each uppercase letter as `!` and its
    lowercase (go.dev/ref/mod, case-encoding), then percent-encoded."""
    return urllib.parse.quote(re.sub(r"[A-Z]", lambda m: "!" + m.group().lower(), text), safe="/!+~")


GO_SEMVER = re.compile(r"v(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?")


def _go_semver(version):
    """A sort key for a semantic version (a release after its prereleases), or None for anything else."""
    match = GO_SEMVER.fullmatch(version)
    if not match:
        return None
    major, minor, patch, pre = match.groups()
    parts = tuple((0, int(p), "") if p.isdigit() and len(p) < 19 else (1, 0, p) for p in pre.split(".")) if pre else ()
    return int(major), int(minor), int(patch), pre is None, parts


class Registry:
    """The lookups of one pass (D-125, D-127): crates.io calls spaced CRATES_GAP apart, and the answers that never
    change (a package's first release, a published version's publisher) kept in `cache`, which the caller saves to the
    store. A missing name is never cached: it may be registered later."""

    def __init__(self, get, cache, sleep=time.sleep, clock=time.monotonic):
        self.get, self.cache, self.sleep, self.clock = get, cache, sleep, clock
        self.last, self.calls, self.bodies = None, 0, {}

    def _get(self, url):
        if url.startswith("https://crates.io/"):
            if self.last is not None:
                wait = CRATES_GAP - (self.clock() - self.last)
                if wait > 0:
                    self.sleep(wait)
            self.last = self.clock()
        self.calls += 1
        return self.get(url)

    def _body(self, registry, name):
        """One registry answer per package and pass: the first release, the versions and their publishers all come
        from it, so a package costs one lookup whatever is asked of it."""
        if (registry, name) not in self.bodies:
            self.bodies[registry, name] = self._get(
                f"https://crates.io/api/v1/crates/{_quote(name)}" if registry == CRATES else
                f"{NPM_REGISTRY}{urllib.parse.quote(name, safe='@')}" if registry == NPM else   # @scope%2Fname
                f"https://pypi.org/pypi/{_quote(name)}/json")
        return self.bodies[registry, name]

    @staticmethod
    def first_key(registry, name):
        return f"{registry}:first:{name}"

    @staticmethod
    def version_key(registry, name, version):
        return f"{registry}:version:{name}:{version}"

    @staticmethod
    def publishers_key(name, version):
        return f"{CRATES}:publishers:{name}:{version}"

    def first_release(self, registry, name):
        """The first release's time, or None when the registry has no such name (or no release of it)."""
        key = self.first_key(registry, name)
        if key in self.cache:
            return self.cache[key]
        status, body = self._body(registry, name)
        if registry == CRATES:
            first = ((body or {}).get("crate") or {}).get("created_at")
        elif registry == NPM:   # the full document: the only one with `time` (S15)
            versions = (body or {}).get("versions")
            live = isinstance(versions, dict) and not all(NPM_PLACEHOLDER.fullmatch(v) for v in versions)
            first = ((body or {}).get("time") or {}).get("created") if live else None
        else:
            uploads = [f.get("upload_time_iso_8601") for files in ((body or {}).get("releases") or {}).values()
                       for f in files or [] if f.get("upload_time_iso_8601")]
            first = min(uploads) if uploads else None
        if status != 404 and first:
            _age_days(first, _now())   # what is no date raises here, before the cache keeps it for every later commit
            self.cache[key] = first
            return first
        return None

    def has_version(self, registry, name, version):
        """Whether the registry has this version now: one removed after the fact (a hijacked crate's, a deleted upload)
        answers no. Only a yes is cached; a yanked crate version still exists and answers yes."""
        key = self.version_key(registry, name, version)
        if self.cache.get(key):
            return True
        status, body = self._body(registry, name)
        if registry == CRATES:
            found = any(isinstance(v, dict) and v.get("num") == version for v in (body or {}).get("versions") or [])
        elif registry == NPM:
            versions = (body or {}).get("versions")
            found = isinstance(versions, dict) and version in versions and not NPM_PLACEHOLDER.fullmatch(version)
        else:
            found = bool(((body or {}).get("releases") or {}).get(version))
        found = status != 404 and found
        if found:
            self.cache[key] = True
        return found

    def publishers(self, name, version):
        """{"by": the login that published this crates.io version ("" when crates.io does not say), "earlier": the
        logins that published any version before it}, or None when crates.io has no such version. One call lists every
        version of the crate; both answers never change once the version exists."""
        key = self.publishers_key(name, version)
        if key in self.cache:
            return self.cache[key]
        status, body = self._body(CRATES, name)
        versions = [v for v in (body or {}).get("versions") or [] if isinstance(v, dict)]
        this = next((v for v in versions if v.get("num") == version), None)
        if status == 404 or this is None or not this.get("created_at"):
            return None

        def login(v):
            return (v.get("published_by") or {}).get("login") or ""

        earlier = {login(v) for v in versions if str(v.get("created_at") or "") < this["created_at"]} - {""}
        answer = {"by": login(this), "earlier": sorted(earlier)}
        self.cache[key] = answer
        return answer

    @staticmethod
    def mark_key(day):
        return f"{GO}:mark:{day}"

    def go_version(self, path, version):
        """{"record": its record number, "zip": its zip's hash} from Go's checksum database, or None when the database
        has no such version (D-168). Both never change once recorded: the database is an append-only log."""
        key = self.version_key(GO, path, version)
        if key in self.cache:
            return self.cache[key]
        url = f"{GO_SUMDB}lookup/{_go_escape(path)}@{_go_escape(version)}"
        status, body = self._get(url)
        if body is None:
            return None
        lines = body.splitlines()
        try:
            record = int(lines[0])
        except (IndexError, ValueError):   # untrusted text (Python KB, ingest.md): converted at the parser
            raise FastError(f"{url}: no record number in the answer") from None
        digest = next((f[2] for f in (line.split() for line in lines[1:3]) if f[:2] == [path, version] and len(f) == 3),
                      None)
        if not digest:
            raise FastError(f"{url}: the answer holds no hash of {path} {version}")
        self.cache[key] = {"record": record, "zip": digest}
        return self.cache[key]

    def go_mark(self, day):
        """The record number of the first version Go's checksum database saw on `day` (YYYY-MM-DD, UTC): the first of
        index.golang.org's entries from that day's start the database answers for (D-168). A version recorded at or
        below it was first seen before that day; marks only grow, so a version old enough once stays so."""
        key = self.mark_key(day)
        if key in self.cache:
            return self.cache[key]
        url = f"{GO_INDEX}index?since={day}T00:00:00Z&limit=10"
        _, body = self._get(url)
        for line in filter(None, (body or "").splitlines()):
            try:
                entry = json.loads(line)
            except (json.JSONDecodeError, RecursionError, ValueError):
                raise FastError(f"{url}: an unreadable entry") from None
            if not isinstance(entry, dict) or not all(isinstance(entry.get(k), str) for k in ("Path", "Version")):
                raise FastError(f"{url}: an entry without a path and a version")
            found = self.go_version(entry["Path"], entry["Version"])
            if found:
                self.cache[key] = found["record"]
                return found["record"]
        raise FastError(f"{url}: no answer names a version Go's checksum database holds")

    def go_listed(self, path):
        """The tagged versions proxy.golang.org lists for a module (pseudo-versions never are); not cached, a list
        grows."""
        _, body = self._get(f"{GO_PROXY}{_go_escape(path)}/@v/list")
        return [v for v in (body or "").split() if _go_semver(v)]


def vet_added(registry, name, versions, now, reg):
    """A package the commit adds: the name exists and is old enough (D-124), and each staged version exists (D-131: two
    of crates.io's hijacked versions in OSV's list were deleted, the crate kept)."""
    key = f"{registry}:{name}"
    first = reg.first_release(registry, name)
    if not first:
        return [Hit("package", key, f"package: {registry} has no {name!r} (a made-up or removed name)")]
    age = _age_days(first, now)
    if age < MIN_AGE_DAYS:
        return [Hit("package", key, f"package: {registry} {name!r} first released {age:.0f} day(s) ago "
                                    f"(under {MIN_AGE_DAYS})")]
    return [Hit("package", key, f"package: {registry} has no {name} {version} (removed, or never published)")
            for version in sorted(versions) if not reg.has_version(registry, name, version)]


def vet_changed(registry, name, old_versions, new_versions, reg):
    """crates.io: a new version whose publisher published no earlier version of the crate blocks (D-124; amended after
    the live run, journal 0050: comparing with the lockfile's old versions only blocked team-kept crates). npm: a new
    version must still be published; npm removes a compromised version and keeps the package (D-141, S15: 10 of 10)."""
    key = f"{registry}:{name}"
    if registry == NPM:
        return [Hit("package", key, f"package: npm has no {name} {version} (removed, as npm does with a compromised "
                                    "version, or never published)")
                for version in sorted(new_versions - old_versions) if not reg.has_version(NPM, name, version)]
    hits = []
    for version in sorted(new_versions - old_versions):
        info = reg.publishers(name, version)
        if info is None:
            hits.append(Hit("package", key, f"package: crates.io has no {name} {version}"))
        elif not info["by"] or not info["earlier"]:
            hits.append(Hit("package", key, f"package: crates.io {name} {version}: publisher not known, not compared",
                            blocks=False))
        elif info["by"] not in info["earlier"]:
            hits.append(Hit("package", key, f"package: crates.io {name} {version} published by {info['by']!r}, who "
                                            f"published no earlier version"))
    return hits


def go_settings(environ=None):
    """(GOSUMDB, the GONOSUMDB patterns) as the go command reads them: the environment first, then the go env file
    (`$GOENV`, else `$XDG_CONFIG_HOME/go/env`, else `~/.config/go/env`; none with GOENV=off); GONOSUMDB falls back to
    GOPRIVATE. Read, never asked of `go`: the project's go.mod can name a `toolchain`, which `go` would fetch and run
    (D-168)."""
    environ = os.environ if environ is None else environ
    where = environ.get("GOENV") or str(pathlib.Path(environ.get("XDG_CONFIG_HOME") or pathlib.Path.home() / ".config",
                                                     "go", "env"))
    filed = {}
    if where != "off":
        try:
            text = pathlib.Path(where).read_text()
        except FileNotFoundError:
            text = ""
        except (OSError, UnicodeDecodeError) as exc:
            raise FastError(f"cannot read the go env file {where}: {exc}") from None
        for line in text.splitlines():
            name, sep, value = line.partition("=")
            if sep:
                filed[name.strip()] = value.strip()

    def setting(name):   # an empty value counts as unset, as the go command reads it
        return environ.get(name) or filed.get(name, "")
    return setting("GOSUMDB"), setting("GONOSUMDB") or setting("GOPRIVATE")


def _go_private(path, patterns):
    """Whether one of the comma-separated glob `patterns` matches the leading elements of module `path`, element by
    element, as the go command matches GOPRIVATE and GONOSUMDB."""
    parts = path.split("/")
    for pattern in filter(None, (p.strip().strip("/") for p in patterns.split(","))):
        globs = pattern.split("/")
        if len(parts) >= len(globs) and all(fnmatch.fnmatchcase(a, g) for a, g in zip(parts, globs)):
            return True
    return False


def go_changes(rel, old_text, new_text):
    """changes() for a go.sum: ("added", GO, path, versions, staged hashes) for a module it starts hashing the zip of,
    ("changed", GO, path, unchanged versions, staged versions, staged hashes) for one whose versions or hashes it
    changes; a module GONOSUMDB (or GOPRIVATE) names, and every module under GOSUMDB=off, a note and no lookup."""
    sumdb, private = go_settings()
    old, new = {}, {}
    for into, text in ((old, old_text), (new, new_text)):
        for (path, version), digest in go_sum(text).items():
            into.setdefault(path, {})[version] = digest
    work, notes = [], []
    for path, staged in sorted(new.items()):
        before = old.get(path, {})
        moved = {v for v, digest in staged.items() if before.get(v) != digest}
        if not moved:
            continue
        if sumdb == "off" or private and _go_private(path, private):
            notes.append(f"not vetted: {rel} go {path} (GOSUMDB=off, or private by GONOSUMDB or GOPRIVATE; D-168)")
        elif before:
            work.append(("changed", GO, path, set(before) - moved, set(staged), staged))
        else:
            work.append(("added", GO, path, set(staged), staged))
    return work, notes


PEP508_NAME = re.compile(r"\s*([A-Za-z0-9](?:[A-Za-z0-9._-]{0,200}[A-Za-z0-9])?)(.*)", re.S)


def manifest_names(text):
    """What a pyproject.toml declares from PyPI (D-169): ({normal name: the name as written}, {name: why it is not
    from PyPI}). Read: the strings in `project.dependencies`, `project.optional-dependencies`, `dependency-groups` (an
    `include-group` table is not a string), `tool.uv.dev-dependencies` and `build-system.requires`, whose packages run
    at build. Not from PyPI: a direct reference (`name @ url`), a name `tool.uv.sources` gives a git, URL or index
    source; left out: the project itself, and a workspace member or path source (local code)."""
    try:
        data = tomllib.loads(text) if text else {}
    except (tomllib.TOMLDecodeError, RecursionError) as exc:
        raise FastError(f"cannot read a staged pyproject.toml: {exc}") from None

    def at(*keys):
        node = data
        for key in keys:
            node = node.get(key) if isinstance(node, dict) else None
        return node

    def groups(node):
        return [g for g in node.values() if isinstance(g, list)] if isinstance(node, dict) else []
    strings = [r for group in ([at("project", "dependencies")] + groups(at("project", "optional-dependencies")) +
                               groups(at("dependency-groups")) + [at("tool", "uv", "dev-dependencies"),
                                                                  at("build-system", "requires")])
               if isinstance(group, list) for r in group if isinstance(r, str)]
    sources = at("tool", "uv", "sources")
    sources = {_normal(PYPI, k): v for k, v in sources.items()} if isinstance(sources, dict) else {}
    own = _normal(PYPI, at("project", "name")) if isinstance(at("project", "name"), str) else None
    found, elsewhere = {}, {}
    for requirement in strings:
        match = PEP508_NAME.match(requirement)
        if not match:
            elsewhere[requirement.strip()[:60]] = "not a PEP 508 name"
            continue
        name, rest = match.groups()
        normal = _normal(PYPI, name)
        source = sources.get(normal)
        entries = source if isinstance(source, list) else [source] if source is not None else []
        if normal == own or any(isinstance(e, dict) and ("workspace" in e or "path" in e) for e in entries):
            continue
        if "@" in rest.split(";", 1)[0]:
            elsewhere[name] = "a direct reference"
        elif entries:
            elsewhere[name] = "its source is in tool.uv.sources"
        else:
            found.setdefault(normal, name)
    return found, elsewhere


def manifest_added(top, env, base, rel):
    """({normal name: name}, notes) of what a staged pyproject.toml adds against HEAD's that the staged `uv.lock` beside
    it does not hold (D-169): a name a lockfile holds was vetted when the lockfile added it, or is in this pass."""
    try:
        old = manifest_names(_old_text(top, env, base, rel))[0]
    except FastError:   # HEAD's file unreadable: every staged name counts as added, which looks up more, not less
        old = {}
    new, elsewhere = manifest_names(_staged_blob(top, env, rel).decode("utf-8", "replace"))
    folder = pathlib.PurePosixPath(rel).parent
    lock = next((b"" if _is_link(top, env, str(d / "uv.lock")) else b
                 for d in (folder, *folder.parents)   # a workspace's is at its root
                 for b in [_blob(top, env, f":0:{d / 'uv.lock'}")] if b is not None), b"")
    locked = {_normal(PYPI, n) for n in packages(PYPI, lock.decode("utf-8", "replace"))[0]}
    added = {k: v for k, v in new.items() if k not in old and k not in locked}
    return added, [f"not vetted: {rel} {name} ({why})" for name, why in sorted(elsewhere.items())]


def changes(top, env, base, paths):
    """What the staged lockfiles change: [("added", registry, name, versions) | ("changed", registry, name, old, new)],
    and the notes; a name a staged manifest adds is ("added", registry, name, set()) (D-169)."""
    work, notes = [], []
    for rel in paths:
        name = pathlib.PurePosixPath(rel).name
        if name in MANIFESTS:
            added, more = manifest_added(top, env, base, rel)
            work.extend(("added", MANIFESTS[name], n, set()) for n in sorted(added))
            notes.extend(more)
            continue
        if not_vetted(name):
            notes.append(f"not vetted: {rel} (no registry D-row for it, D-125)")
        if name not in VETTED:
            continue
        registry = VETTED[name]
        old_text, new_text = _old_text(top, env, base, rel), _staged_blob(top, env, rel).decode("utf-8", "replace")
        if registry == GO:
            found, more = go_changes(rel, old_text, new_text)
            work.extend(found)
            notes.extend(more)
            continue
        old, _ = packages(registry, old_text)
        new, elsewhere = packages(registry, new_text)
        for other in sorted(elsewhere):
            notes.append(f"not vetted: {rel} {other} (not from {registry})")
        for pkg in sorted(new):
            if pkg not in old:
                work.append(("added", registry, pkg, new[pkg]))
            elif registry in (CRATES, NPM) and new[pkg] - old[pkg]:
                work.append(("changed", registry, pkg, old[pkg], new[pkg]))
    return work, notes


def uncached(work, cache, now=None):
    """The packages `work` needs a registry answer for that the cache cannot give: one lookup each; and Go's day mark,
    when an added module needs it (D-168)."""
    units = set()
    for item in work:
        kind, registry, name = item[:3]
        if kind == "added":
            versions = item[3]
            keys = [Registry.first_key(registry, name), *(Registry.version_key(registry, name, v) for v in versions)]
            if registry == GO and now and Registry.first_key(GO, name) not in cache and \
                    Registry.mark_key(_go_day(now)) not in cache:
                units.add((GO, ""))
        else:
            old, new = item[3], item[4]
            keys = [Registry.publishers_key(name, v) if registry == CRATES else Registry.version_key(registry, name, v)
                    for v in new - old]
        if any(k not in cache for k in keys):
            units.add((registry, name))
    return units


def _go_day(now):
    return (now - datetime.timedelta(days=MIN_AGE_DAYS)).strftime("%Y-%m-%d")


def vet_go(item, now, reg):
    """A Go module a staged go.sum adds or changes (D-168): each new or rehashed version is in Go's checksum database
    with the staged hash; an added module was first seen there MIN_AGE_DAYS ago, by the record of its staged version
    or, when that is younger, of the lowest version proxy.golang.org lists (a fresh release of an old module)."""
    kind, _, path = item[:3]
    staged = item[-1]
    key = f"{GO}:{path}"
    hits, records = [], []
    for version in sorted(item[3] if kind == "added" else item[4] - item[3]):
        found = reg.go_version(path, version)
        if found is None:
            hits.append(Hit("package", key, f"package: Go's checksum database has no {path} {version} (a made-up "
                                            "or removed module, or a version never published)"))
        elif not staged[version]:
            hits.append(Hit("package", key, f"package: go.sum holds two different hashes of {path} {version}"))
        elif found["zip"] != staged[version]:
            hits.append(Hit("package", key, f"package: go.sum's hash of {path} {version} is not Go's checksum "
                                            "database's (an edited go.sum, or a module changed under its version)"))
        else:
            records.append(found["record"])
    first = Registry.first_key(GO, path)
    if kind != "added" or not records or first in reg.cache:
        return hits
    day, record = _go_day(now), min(records)
    mark = reg.go_mark(day)
    if record > mark:
        listed = sorted(reg.go_listed(path), key=_go_semver)
        lowest = reg.go_version(path, listed[0]) if listed else None
        record = min(record, lowest["record"]) if lowest else record
    if record <= mark:
        reg.cache[first] = record
        return hits
    return hits + [Hit("package", key, f"package: go {path!r} first seen by Go's checksum database under "
                                       f"{MIN_AGE_DAYS} days ago (record {record}; {day} began at record {mark}; D-168)")]


def _moved_files(top, env, base, paths):
    """A hit for each package a staged lockfile fetches from another place than its own on the registry (D-232), and for
    each that HEAD's lockfile took from the registry and this one takes from a git source or another registry (D-235).
    What HEAD's lockfile already held is not this commit's. A new name from a git source stays a note (D-125)."""
    hits = []
    for rel in paths:
        registry = VETTED.get(pathlib.PurePosixPath(rel).name)
        if registry not in (NPM, PYPI, CRATES):
            continue
        old_text, new_text = _old_text(top, env, base, rel), _staged_blob(top, env, rel).decode("utf-8", "replace")
        moved = sorted(file_urls(registry, new_text) - file_urls(registry, old_text))
        hits += [Hit("package", f"{registry}:{name}", f"package: {rel} fetches {name} {version} from {url[:200]}, which is "
                                                      f"not {registry}'s file of that name and version")
                 for name, version, url in moved]
        (held, _), (_, elsewhere) = packages(registry, old_text), packages(registry, new_text)
        before = packages(registry, old_text)[1] | {name for name, _, _ in moved}
        hits += [Hit("package", f"{registry}:{name}", f"package: {rel} takes {name} from a source that is not {registry}, "
                                                      f"where HEAD's took it")
                 for name in sorted(elsewhere & set(held) - before)]
    return hits


def lockfiles(top, env, base, paths, now, reg, slow=False):
    work, notes = changes(top, env, base, paths)
    needed = len(uncached(work, reg.cache, now))
    if needed > CAP and not slow:
        raise FastError(f"{needed} registry lookups needed, more than {CAP} at commit (D-127): run "
                        f"`own fast --slow` once (about {needed} s, the answers are cached), then commit again")
    hits = _moved_files(top, env, base, paths)
    for item in work:
        try:
            if item[1] == GO:
                hits.extend(vet_go(item, now, reg))
            elif item[0] == "added":
                hits.extend(vet_added(item[1], item[2], item[3], now, reg))
            else:
                hits.extend(vet_changed(item[1], item[2], item[3], item[4], reg))
        except FastError:
            raise
        except Exception as exc:   # whatever a stranger wrote: the commit stops with the package's name (D-240)
            raise FastError(f"{item[1]} {item[2]}: the name or the registry's answer has a shape that cannot be read "
                            f"({type(exc).__name__})") from None
    return hits, notes


# --- known malicious: OSV's MAL- entries, offline ------------------------------------------------------------------

def _normal(registry, name):
    """The form a registry compares names in: PyPI's PEP 503 name, crates.io's (case and `-`/`_` alike)."""
    if registry == PYPI:
        return "-".join(part for part in name.lower().replace("_", "-").replace(".", "-").split("-") if part)
    return name.lower().replace("_", "-") if registry == CRATES else name


def mal_index(osv_cache, ecosystem, registry):
    """{normal name: [MAL id, version, ...] with "*" for every version} of the `MAL-` entries in the floor's cached OSV
    database for `ecosystem`, and that database's download date; (None, "") when none is cached. The index is kept
    beside the databases and rebuilt when the database file changes (npm's: 222,729 entries, about 4 s)."""
    db = pathlib.Path(osv_cache) / "osv-scalibr" / ecosystem / "all.zip"
    if not db.exists():
        return None, ""
    stat = db.stat()
    stamp = f"{stat.st_mtime_ns}:{stat.st_size}"
    date = datetime.datetime.fromtimestamp(stat.st_mtime, datetime.UTC).strftime("%Y-%m-%d")
    path = pathlib.Path(osv_cache) / "mal-index" / f"{ecosystem}.json"
    try:
        kept = json.loads(path.read_text())
        if kept.get("stamp") == stamp:
            return kept["names"], date
    except (OSError, json.JSONDecodeError, RecursionError, ValueError, AttributeError, KeyError):
        pass
    names = {}
    try:
        with zipfile.ZipFile(db) as archive:
            for entry in archive.namelist():
                if not entry.startswith("MAL-"):
                    continue
                try:
                    data = json.loads(archive.read(entry))
                except (json.JSONDecodeError, RecursionError, ValueError):   # untrusted (Python KB, ingest.md)
                    raise FastError(f"OSV's {ecosystem} database holds an unreadable entry {entry!r}") from None
                if data.get("withdrawn"):
                    continue
                for affected in data.get("affected") or []:
                    name = (affected.get("package") or {}).get("name")
                    if not isinstance(name, str):
                        continue
                    versions = [v for v in affected.get("versions") or [] if isinstance(v, str)]
                    row = names.setdefault(_normal(registry, name), [data.get("id", entry[:-5])])
                    row.extend(versions or ["*"])
    except zipfile.BadZipFile as exc:
        raise FastError(f"OSV's {ecosystem} database is unreadable: {exc}") from None
    path.parent.mkdir(mode=0o700, exist_ok=True)
    path.write_text(json.dumps({"stamp": stamp, "names": names}))
    path.chmod(0o600)
    return names, date


def npm_packages(text):
    """{name: {version, ...}} of a package-lock.json, wherever each package is fetched from."""
    found = {}

    def add(name, pkg):
        if isinstance(pkg.get("version"), str):
            found.setdefault(name, set()).add(pkg["version"])
    _npm_entries(text, add)
    return found


def _get(url):
    request = urllib.request.Request(url, headers={"User-Agent": AGENT})
    try:
        return answer(request, 60, ANSWER_MAX, 300)[1]
    except (urllib.error.URLError, http.client.HTTPException, OSError, TooLarge) as exc:
        raise FastError(f"{url}: no answer ({exc})") from None


def fetch_datadog(cache):
    """Datadog's npm and PyPI manifests at its default branch's head into `cache`/<commit>/ (D-139, D-140): names and
    versions only, never a sample archive. A file is kept only when its bytes match the size and git blob id GitHub's
    contents API gives (Python KB: a download is checked whole). Returns the fetch's `source.json` record."""
    api = f"https://api.github.com/repos/{DATADOG}"
    try:
        branch = json.loads(_get(api))["default_branch"]
        sha = json.loads(_get(f"{api}/commits/{urllib.parse.quote(branch, safe='')}"))["sha"]
    except (json.JSONDecodeError, RecursionError, ValueError, KeyError, TypeError) as exc:
        raise FastError(f"GitHub's answer for {DATADOG} is unreadable: {exc}") from None
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise FastError(f"not a commit id: {sha!r}")
    cache = pathlib.Path(cache)
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    part = pathlib.Path(tempfile.mkdtemp(prefix=f".{sha[:12]}-", dir=cache))
    source = {"repository": f"https://github.com/{DATADOG}", "license": "Apache-2.0", "commit": sha,
              "fetched": _now().strftime("%Y-%m-%dT%H:%M:%SZ"), "files": {}}
    try:
        for directory in DATADOG_DIRS:
            try:
                listing = json.loads(_get(f"{api}/contents/samples/{directory}?ref={sha}"))
                entry = next(e for e in listing if e.get("name") == "manifest.json" and e.get("type") == "file")
            except (json.JSONDecodeError, RecursionError, ValueError, StopIteration, AttributeError, TypeError) as exc:
                raise FastError(f"no manifest.json listed under samples/{directory}: {exc}") from None
            data = _get(f"https://raw.githubusercontent.com/{DATADOG}/{sha}/samples/{directory}/manifest.json")
            blob = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
            if len(data) != entry.get("size") or blob != entry.get("sha"):
                raise FastError(f"{directory}/manifest.json incomplete: {len(data)} of {entry.get('size')} bytes")
            try:
                names = json.loads(data)
            except (json.JSONDecodeError, RecursionError, ValueError) as exc:
                raise FastError(f"{directory}/manifest.json unreadable: {exc}") from None
            if not isinstance(names, dict):
                raise FastError(f"{directory}/manifest.json is not a name map")
            (part / f"{directory}.json").write_bytes(data)
            source["files"][directory] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                          "git_blob": blob, "names": len(names)}
        (part / "source.json").write_text(json.dumps(source, indent=1) + "\n")
        for path in part.iterdir():
            path.chmod(0o600)
        cleanup.remove_tree(cache / sha)
        part.rename(cache / sha)
    finally:
        cleanup.remove_tree(part)
    return source


def datadog_latest(cache):
    """(directory, its source.json record) of the newest Datadog fetch in `cache`, or (None, None) when none."""
    fetched = []
    for path in pathlib.Path(cache).glob("*/source.json") if cache and pathlib.Path(cache).is_dir() else ():
        try:
            record = json.loads(path.read_text())
            fetched.append((str(record["fetched"]), path.parent, record))
        except (OSError, json.JSONDecodeError, RecursionError, ValueError, KeyError, TypeError):
            continue
    if not fetched:
        return None, None
    _, directory, record = max(fetched, key=lambda f: f[0])
    return directory, record


def datadog_manifest(cache, directory):
    """The name map of `directory` (npm, pypi) in the newest fetch: {name: None (every version) or [versions]}, the
    fetch's record; ({}, None) when none was fetched."""
    path, record = datadog_latest(cache)
    if path is None:
        return {}, None
    try:
        data = json.loads((path / f"{directory}.json").read_text())
    except (OSError, json.JSONDecodeError, RecursionError, ValueError) as exc:   # untrusted (Python KB, ingest.md)
        raise FastError(f"Datadog's {directory} manifest in {path} is unreadable: {exc}") from None
    return (data if isinstance(data, dict) else {}), record


def datadog_index(cache, registry):
    """{normal name: [label, version, ... or "*"]} of Datadog's names for `registry` in the newest fetch (D-140), and
    that fetch's date; (None, "") when none was fetched or the dataset has no such registry (crates.io)."""
    directory = next((d for d, r in DATADOG_DIRS.items() if r == registry), None)
    if directory is None:
        return None, ""
    manifest, record = datadog_manifest(cache, directory)
    if record is None:
        return None, ""
    label = f"Datadog dataset {str(record.get('commit', ''))[:12]}"
    index = {}
    for name, versions in manifest.items():
        if not isinstance(name, str):
            continue
        listed = [v for v in versions if isinstance(v, str)] if isinstance(versions, list) else []
        index.setdefault(_normal(registry, name), [label]).extend(listed or ["*"])
    return index, str(record.get("fetched", ""))[:10]


def _lock_versions(registry, text):
    """{name: set of versions} that a lockfile's text holds."""
    return npm_packages(text) if registry == NPM else packages(registry, text)[0]


def _entry(row):
    """The list entry a malicious hit's key holds: OSV's id, or `datadog`, whose list has none (D-232)."""
    return "datadog" if row[0].startswith("Datadog") else row[0]


def _age_note(what, date, now):
    """A note naming `own fast --refresh` when a list the pass read (its fetch date YYYY-MM-DD) is older than
    LIST_AGE_DAYS; None when it is not, or with no date or no `now` (D-170). It never blocks: no fetch at commit."""
    try:
        days = (now - datetime.datetime.strptime(date[:10], "%Y-%m-%d").replace(tzinfo=datetime.UTC)).days
    except (TypeError, ValueError):
        return None
    return f"{what} is {days} days old (of {date[:10]}): `own fast --refresh` (D-170)" if days > LIST_AGE_DAYS else None


OSV_SEED = {   # one package per ecosystem, so one osv-scanner run downloads all four databases (D-170)
    "Cargo.lock": 'version = 4\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\n'
                  'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
    "uv.lock": 'version = 1\nrequires-python = ">=3.12"\n\n[[package]]\nname = "requests"\nversion = "2.32.3"\n'
               'source = { registry = "https://pypi.org/simple" }\n',
    # npm: with a root name, its dependencies and `resolved`; osv-scanner reads a bare entry but matches it against no
    # database, so npm's was never refreshed (the first live refresh, journal 0091)
    "package-lock.json": '{"name": "seed", "lockfileVersion": 3, "requires": true, "packages": {"": {"name": "seed", '
                         '"dependencies": {"left-pad": "1.3.0"}}, "node_modules/left-pad": {"version": "1.3.0", '
                         '"resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}\n',
    "go.mod": "module example.com/refresh\n\ngo 1.22\n\nrequire github.com/BurntSushi/toml v1.4.0\n",
}


OSV_ECOSYSTEMS = ("crates.io", "PyPI", "npm", "Go")


def fetch_osv(cache, run=subprocess.run):
    """OSV's crates.io, PyPI, npm and Go databases into `cache` by hand (D-170): the floor's osv-scanner flags
    (`--offline-vulnerabilities --download-offline-databases --no-resolve`, D-072) over a scratch tree of OSV_SEED,
    in the floor's empty environment. Each ecosystem must say it loaded its database, or the refresh fails loudly: a
    seed osv-scanner reads but matches against nothing refreshes nothing, without a word. Returns {ecosystem:
    download date} of every database in the cache."""
    cache = pathlib.Path(cache)
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-refresh-"))
    try:
        tree = scratch / "tree"
        tree.mkdir()
        argv = [str(floor.BIN / "osv-scanner"), "scan", "source", "--offline-vulnerabilities",
                "--download-offline-databases", "--no-resolve", "--format", "json"]
        for name, text in OSV_SEED.items():
            (tree / name).write_text(text)
            argv += ["-L", str(tree / name)]
        try:
            result = run(argv, cwd=scratch, env=dict(floor._env(scratch), OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=str(cache)),
                         capture_output=True, text=True, timeout=floor.TIMEOUT, stdin=subprocess.DEVNULL)
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise FastError(f"osv-scanner did not refresh its databases: {exc}") from None
    finally:
        cleanup.remove_tree(scratch)
    lines = (result.stderr or "").strip().splitlines() or [""]
    if result.returncode not in (0, 1):   # 1: the seed's packages have advisories, which is fine
        raise FastError(f"osv-scanner exited {result.returncode}: {lines[-1][:300]}")
    missing = [e for e in OSV_ECOSYSTEMS if not any(line.startswith(f"Loaded {e} local db") for line in lines)]
    if missing:
        raise FastError(f"osv-scanner loaded no database for {', '.join(missing)}, so none was refreshed")
    return floor.database_dates(cache)


def known_malicious(top, env, base, paths, osv_cache, datadog_cache=None, now=None):
    """Hits for each package version a staged lockfile adds or changes that OSV's `MAL-` list (D-131) or Datadog's
    names (D-140) hold as malicious, and notes. Each hit's key holds the list's entry, so an
    acceptance of the package for another reason does not let it pass (D-232). A name a staged manifest adds has no version (D-169): a list entry for
    every version blocks, one that lists versions prints."""
    hits, notes = [], []
    for rel in paths:
        file = pathlib.PurePosixPath(rel).name
        added = manifest_added(top, env, base, rel)[0] if file in MANIFESTS else None
        if file not in MALICIOUS and not added:
            continue
        ecosystem, registry = MALICIOUS[file] if added is None else ("PyPI", MANIFESTS[file])
        lists = []
        if osv_cache is None:
            notes.append(f"not checked against OSV's malicious list: {rel} (no OSV cache given)")
        else:
            index, date = mal_index(osv_cache, ecosystem, registry)
            if index is None:
                notes.append(f"not checked against OSV's malicious list: {rel} (no {ecosystem} database cached; "
                             "`own floor` or `own sweep` fetches it, D-072)")
            else:
                lists.append((index, f"OSV database of {date}"))
                notes.append(_age_note(f"OSV's {ecosystem} database", date, now))
        if registry in DATADOG_DIRS.values():
            index, date = datadog_index(datadog_cache, registry) if datadog_cache else (None, "")
            if index is None:
                notes.append(f"not checked against Datadog's list: {rel} (none fetched; `own fast --fetch-datadog`, "
                             "D-140)")
            else:
                lists.append((index, f"fetched {date}"))
                notes.append(_age_note("Datadog's list", date, now))
        if not lists:
            continue
        if added is not None:
            for name in sorted(added):
                row, source = next(((index[name], source) for index, source in lists if index.get(name)), (None, ""))
                if row:
                    every = "*" in row[1:]
                    hits.append(Hit("malicious", f"{registry}:{name}:{_entry(row)}", (
                        f"package: {registry} {name} is known malicious ({row[0]}, {source})" if every else
                        f"package: {registry} {name}: {row[0]} lists versions of it as malicious ({source}); "
                        f"{rel} pins none (D-169)"), blocks=every))
            continue

        old = _lock_versions(registry, _old_text(top, env, base, rel))
        for name, versions in sorted(_lock_versions(registry, _staged_blob(top, env, rel).decode("utf-8", "replace")).items()):
            for version in sorted(versions - old.get(name, set())):
                for index, source in lists:
                    row = index.get(_normal(registry, name))
                    if row and ("*" in row[1:] or version in row[1:]):
                        hits.append(Hit("malicious", f"{registry}:{name}:{_entry(row)}", f"package: {registry} {name} {version} is "
                                        f"known malicious ({row[0]}, {source})"))
                        break
    return hits, [n for n in notes if n]


# --- look-alike names (D-147, spike S18) ---------------------------------------------------------------------------

def fetch_lists(cache):
    """The top-name lists of D-147 into `cache`/<fetched>/: `pypi.json` and `npm.json` (normal names in rank order)
    and `source.json`. PyPI: hugovk's top-pypi-packages JSON. npm: npm-high-impact's `lib/top.js`, its tarball checked
    against the registry's `dist.integrity` and read in memory as text, never imported or run. Returns the record."""
    try:
        rows = json.loads(_get(NAME_LISTS[PYPI]))
        pypi = [row["project"] for row in rows["rows"]]
        doc = json.loads(_get(NAME_LISTS[NPM]))
        tarball, integrity = doc["dist"]["tarball"], doc["dist"]["integrity"]
    except (json.JSONDecodeError, RecursionError, ValueError, KeyError, TypeError) as exc:
        raise FastError(f"a top-name list's answer is unreadable: {exc}") from None
    if not all(isinstance(n, str) for n in pypi):
        raise FastError("hugovk's list holds a name that is not a string")
    if not str(tarball).startswith(NPM_REGISTRY):   # `file:` is a URL too (D-253)
        raise FastError(f"npm-high-impact: its tarball is not on npm's registry: {str(tarball)[:200]!r}")
    data = _get(tarball)
    algo, _, want = str(integrity).partition("-")
    if algo not in ("sha512", "sha384", "sha256") or \
            base64.b64encode(hashlib.new(algo, data).digest()).decode() != want:
        raise FastError(f"npm-high-impact: the tarball does not match its integrity {integrity!r}")
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            member = archive.getmember("package/lib/top.js")
            if not member.isfile() or member.size > 8 * 1024 * 1024:
                raise FastError("npm-high-impact: package/lib/top.js is not a file of at most 8 MB")
            text = archive.extractfile(member).read().decode("utf-8")
    except (tarfile.TarError, KeyError, UnicodeDecodeError, OSError) as exc:
        raise FastError(f"npm-high-impact: unreadable tarball: {exc}") from None
    npm = re.findall(r"^\s*'([^'\n]+)',?\s*$", text, re.M)
    if len(pypi) < 1000 or len(npm) < 1000:
        raise FastError(f"a top-name list is too short to be the one D-147 names: PyPI {len(pypi)}, npm {len(npm)}")
    lists = {PYPI: list(dict.fromkeys(_lookalike_normal(PYPI, n) for n in pypi)),
             NPM: list(dict.fromkeys(_lookalike_normal(NPM, n) for n in npm))}
    fetched = _now().strftime("%Y-%m-%dT%H:%M:%SZ")
    source = {"fetched": fetched, PYPI: {"url": NAME_LISTS[PYPI], "last_update": rows.get("last_update"),
                                         "names": len(lists[PYPI])},
              NPM: {"url": NAME_LISTS[NPM], "integrity": integrity, "names": len(lists[NPM])}}
    cache = pathlib.Path(cache)
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    stamp = fetched.replace("-", "").replace(":", "")
    part = pathlib.Path(tempfile.mkdtemp(prefix=f".{stamp}-", dir=cache))
    try:
        for registry, names in lists.items():
            (part / f"{registry}.json").write_text(json.dumps(names) + "\n")
        (part / "source.json").write_text(json.dumps(source, indent=1) + "\n")
        for path in part.iterdir():
            path.chmod(0o600)
        cleanup.remove_tree(cache / stamp)
        part.rename(cache / stamp)
    finally:
        cleanup.remove_tree(part)
    return source


def name_list(cache, registry):
    """(the normal names of `registry`'s top list in rank order, the fetch date) from the newest fetch in `cache`;
    (None, "") when none was fetched."""
    fetched = []
    for path in pathlib.Path(cache).glob("*/source.json") if cache and pathlib.Path(cache).is_dir() else ():
        try:
            fetched.append((str(json.loads(path.read_text())["fetched"]), path.parent))
        except (OSError, json.JSONDecodeError, RecursionError, ValueError, KeyError, TypeError):
            continue
    if not fetched:
        return None, ""
    when, directory = max(fetched)
    try:
        names = json.loads((directory / f"{registry}.json").read_text())
    except (OSError, json.JSONDecodeError, RecursionError, ValueError) as exc:   # untrusted (Python KB, ingest.md)
        raise FastError(f"the {registry} top-name list in {directory} is unreadable: {exc}") from None
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        raise FastError(f"the {registry} top-name list in {directory} is not a list of names")
    return names, when[:10]


def _lookalike_normal(registry, name):
    """PyPI's PEP 503 name; npm's name in lower case, a scoped name kept whole (`@types/node` is not `node`)."""
    return _normal(registry, name) if registry == PYPI else name.lower()


def _deletions(word, depth):
    out, frontier = {word}, {word}
    for _ in range(depth):
        frontier = {w[:i] + w[i + 1:] for w in frontier for i in range(len(w))}
        out |= frontier
    return out


def _distance(a, b, cap):
    """Optimal string alignment distance (a swap of neighbours is one edit), or cap + 1 once it is over `cap`."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    before, row = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        current = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            current[j] = min(row[j] + 1, current[j - 1] + 1, row[j - 1] + (a[i - 1] != b[j - 1]))
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                current[j] = min(current[j], before[j - 2] + 1)
        before, row = row, current
    return row[-1]


class Lookalikes:
    """D-147's rule over one registry's top list (S18): a name not on the list blocks when it is one edit from a listed
    name (both at least 5 characters) or two from one of at least 9 (T1, a typo); when stripping one prefix and/or one
    suffix leaves a listed name of at least 4 (T2, an affix: `liblxml3`); or when its tokens hold the tokens of one of
    the list's first 1,000 names of at least 4 characters plus more (T3: `definitely-not-requests`). Symmetric
    deletions index the list, so a lookup costs microseconds, not a pass over 17,000 names."""

    def __init__(self, names):
        self.listed = set(names)
        self.one, self.two = {}, {}
        for name in names:
            if len(name) >= 5:
                for variant in _deletions(name, 1):
                    self.one.setdefault(variant, set()).add(name)
            if len(name) >= 9:
                for variant in _deletions(name, 2):
                    self.two.setdefault(variant, set()).add(name)
        self.tokens = {"-".join(re.split(r"[-_.]", n)): n for n in names[:TOKEN_TOP] if len(n) >= TOKEN_MIN}

    def match(self, name):
        """(rule, listed name) for the first test that fires, or None (also for a listed name)."""
        if name in self.listed:
            return None
        for index, cap, shortest in ((self.one, 1, 5), (self.two, 2, 7)):
            if len(name) < shortest:
                continue
            near = sorted({n for v in _deletions(name, cap) for n in index.get(v, ())})
            for listed in near:
                if _distance(name, listed, cap) <= cap:
                    return "one or two letters off", listed
        for prefix in ("",) + LOOKALIKE_PREFIXES:
            if not name.startswith(prefix):
                continue
            rest = name[len(prefix):]
            digits = re.search(r"\d+$", rest)
            for suffix in ("",) + tuple(s for s in LOOKALIKE_SUFFIXES if rest.endswith(s)) + \
                    ((digits.group(),) if digits else ()):
                core = rest[:len(rest) - len(suffix)]
                if (prefix or suffix) and len(core) >= 4 and core in self.listed:
                    return "an affix around", core
        tokens = re.split(r"[-_.]", name)
        for i, j in itertools.combinations(range(len(tokens) + 1), 2):
            listed = self.tokens.get("-".join(tokens[i:j])) if j - i < len(tokens) else None
            if listed:
                return "a longer name around", listed
        return None


def lookalikes(top, env, base, paths, lists_cache, now=None):
    """Hits for each npm or PyPI package a staged lockfile (or a staged pyproject.toml, D-169) adds whose name looks like
    one of its registry's top names and is not one (D-147); notes for a lockfile no list was fetched for. crates.io has no list (D-147)."""
    hits, notes, rules = [], [], {}
    for rel in paths:
        file = pathlib.PurePosixPath(rel).name
        registry = VETTED.get(file) or MANIFESTS.get(file)
        if registry not in (PYPI, NPM):
            continue
        added = sorted(manifest_added(top, env, base, rel)[0]) if file in MANIFESTS else \
            sorted(set(_lock_versions(registry, _staged_blob(top, env, rel).decode("utf-8", "replace"))) -
                   set(_lock_versions(registry, _old_text(top, env, base, rel))))
        if not added:
            continue
        if registry not in rules:
            names, date = name_list(lists_cache, registry) if lists_cache else (None, "")
            rules[registry] = (Lookalikes(names), date) if names else None
            note = _age_note(f"the {registry} top-name list", date, now) if names else None
            if note:
                notes.append(note)
        if rules[registry] is None:
            notes.append(f"not checked for look-alike names: {rel} (no top-name list fetched; `own fast "
                         "--fetch-lists`, D-147)")
            continue
        rule, date = rules[registry]
        for name in added:
            found = rule.match(_lookalike_normal(registry, name))
            if found:
                how, listed = found
                hits.append(Hit("package", f"{registry}:{name}", f"package: {registry} {name} looks like the top "
                                f"name {listed} ({how}; list fetched {date}, D-147)"))
    return hits, notes


# --- the pass ------------------------------------------------------------------------------------------------------

def _now():
    return datetime.datetime.now(datetime.UTC)


def run(repo, accepted=None, get=None, now=None, cache=None, slow=False, sleep=time.sleep, osv_cache=None,
        datadog_cache=None, lists_cache=None, secrets_accepted=None, legacy=None):
    """The fast pass over `repo`'s staged index. `accepted` maps a package's REGISTRY:NAME to its acceptance's reason
    (D-126), `secrets_accepted` a secret's (repo id, FILE:RULE, fingerprint) to its reason, and `legacy` a secret's
    FILE:RULE accepted before D-165, with no repo, to its date, which only prints a note (D-165); `cache`
    holds the registries' immutable answers and gains the new ones, also when the pass stops on an error (D-127);
    `slow` lifts the commit-time cap on lookups; `osv_cache` is the floor's OSV database cache, for the malicious
    list (D-131), `datadog_cache` holds Datadog's fetched names (D-140), and `lists_cache` the top-name lists for the
    look-alike rule (D-147). `get` and `sleep` stand in for the network and the clock in tests."""
    accepted, get = accepted or {}, get or fetch
    secrets_accepted, legacy = secrets_accepted or {}, legacy or {}
    cache = {} if cache is None else cache
    now = now or _now()
    top = _top(repo)
    env = git_env(top)
    reg = Registry(get, cache, sleep=sleep)
    out = Result(repo=str(top))
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-fast-"))
    try:
        started = time.monotonic()
        base, paths, links = staged(top, env)
        out.hits.extend(linked_lockfiles(links))
        out.notes.extend(f"not vetted: {rel} (a link, D-300)" for rel in links if not_vetted(pathlib.PurePosixPath(rel).name))
        out.times["index"] = time.monotonic() - started
        for part, step in (("secrets", lambda: secrets(top, env, scratch)),
                           ("shell", lambda: shell(top, env, paths, scratch)),
                           ("packages", lambda: lockfiles(top, env, base, paths, now, reg, slow)),
                           ("malicious", lambda: known_malicious(top, env, base, paths, osv_cache, datadog_cache,
                                                                 now)),
                           ("lookalike", lambda: lookalikes(top, env, base, paths, lists_cache, now))):
            started = time.monotonic()
            found = step()
            if part in ("packages", "malicious", "lookalike"):
                found, notes = found
                out.notes.extend(notes)
            out.hits.extend(found)
            out.times[part] = time.monotonic() - started
    finally:
        cleanup.remove_tree(scratch)
    out.lookups = reg.calls
    repo_key = repo_id(top, env) if any(h.check == "secrets" for h in out.hits) else ""
    for hit in out.hits:
        if not hit.blocks:
            hit.accepted = ""
        elif hit.check == "secrets":
            hit.accepted = secrets_accepted.get((repo_key, hit.key, hit.value), "")
            if not hit.accepted and hit.key in legacy:
                out.notes.append(f"the acceptance of {hit.key} from {legacy[hit.key]} names no repo, so it holds "
                                 f"nowhere; accept again here (D-165)")
        else:
            hit.accepted = accepted.get(hit.key, "")
    out.notes = list(dict.fromkeys(out.notes))   # a list two lockfiles read is named once
    return out
