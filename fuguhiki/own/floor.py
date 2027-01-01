"""The deterministic floor (T-044; D-070..D-078, D-083, D-086): Arch-packaged scanners over one project at one pin,
findings into the private store, counts out.

Nothing here compiles or runs the scanned code, so the floor runs on forks too (D-083). The tree is written out of git
object by object (`ls-tree` + `cat-file`), never checked out: no `.gitattributes` filter, smudge or export rule of the
scanned repo applies, and symlinks and submodules are listed as unread instead of followed. Every tool runs by its
`/usr/bin` path with a scratch HOME, so neither the owner's dotfiles nor a copy in `~/.cargo` can change it, and its
pacman version goes into the sweep record (D-079). A check that could not run is recorded as such: the gate counts
it as blocking (D-059).

Stored per tool: gitleaks every leak (HIGH; the secret itself never, gitleaks runs with --redact; the project's own
`.gitleaks.toml`, `.gitleaksignore` and `gitleaks:allow` comments never apply, S13), but not a generic-api-key hit on
a comment line of prose (D-206); osv-scanner one
finding per vulnerability group, severity from its CVSS score; zizmor every finding at its own severity; actionlint
every error (MEDIUM for an untrusted expression in a script, LOW otherwise); shellcheck errors and warnings (not
SC1007, SC2034 or SC2054, nor SC1087 in a POSIX sh script, D-161, D-206); deno lint
only the rules in DENO_SECURITY; eslint only the rules in ESLINT_RULES, plus a file it could not parse (LOW), run in
the sandbox because its config is code (D-132, S14). The rest is counted, not stored.
"""
import collections
import contextlib
import dataclasses
import datetime
import errno
import json
import os
import pathlib
import re
import subprocess
import tempfile
import tomllib

from fuguhiki import cleanup, gitrange, sandbox

BIN = pathlib.Path("/usr/bin")
TIMEOUT = 900
LOCKFILES = ("Cargo.lock", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "go.mod",
             "uv.lock", "poetry.lock", "pdm.lock", "pylock.toml", "Pipfile.lock", "requirements.txt", "composer.lock",
             "Gemfile.lock", "gems.locked")   # what osv-scanner 2.8.1 reads of the languages checked here (D-300)
MANIFESTS = {"Cargo.toml": ("Cargo.lock",),
             "package.json": ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"),
             "pyproject.toml": ("uv.lock", "poetry.lock", "pdm.lock", "pylock.toml", "requirements.txt", "Pipfile.lock")}
# A name that says "I pin packages", for tools that are not on the list: such a file is named as not read, never passed over
PINS = re.compile(r".+\.lock(?:b|ed|file)?|(?:.*[-._])?lock\.(?:json|ya?ml|toml)|pylock\..+\.toml|requirements.*\.txt"
                  r"|package\.resolved|go\.work\.sum|.+\.freeze|npm-shrinkwrap\.json", re.I | re.S)
VENDORED = re.compile(r"(^|/)(node_modules|vendor|third_party)/")
DENO_REFUSE = ("deno.json", "deno.jsonc")   # a config can load a lint plugin: a fork's is refused (D-086, D-210)
DENO_SECURITY = ("no-eval",)
ESLINT_RULES = ("no-eval", "no-implied-eval", "no-new-func")   # core rules on the command line, no config (D-132)
ESLINT_ARGS = ("--no-config-lookup", "--no-inline-config", "--format", "json",
               "--rule", json.dumps({rule: "error" for rule in ESLINT_RULES}),
               "--global", "setTimeout,setInterval",   # no-implied-eval reports only names declared global (S14)
               "--ext", ".jsx", "--parser-options", "ecmaFeatures:{jsx:true}",
               "--ignore-pattern", "**/vendor/", "--ignore-pattern", "**/third_party/", ".")   # node_modules: default
SHELL_SHEBANG = re.compile(rb"^#!\s*(/usr)?/bin/(env\s+)?(ba|da|k)?sh\b")
POSIX_SHEBANG = re.compile(r"^#!\s*(/usr)?/bin/(env\s+)?(da)?sh\b")
SAVED_PAGE = "browser-saved page"


class FloorError(RuntimeError):
    """The floor cannot start (no such pin, the tree cannot be written out)."""


@dataclasses.dataclass
class Check:
    tool: str
    version: str = ""
    status: str = "ran"         # ran | nothing | refused | failed
    reason: str = ""
    raw: int = 0                # what the tool reported
    findings: list = dataclasses.field(default_factory=list)   # what goes into the store
    databases: dict = dataclasses.field(default_factory=dict)  # osv-scanner: ecosystem -> download date (UTC)
    left_out: list = dataclasses.field(default_factory=list)   # osv-scanner: the profile's unbuilt lockfiles (D-224)
    silenced: int = 0           # lines on which the tree tells the tool to be quiet, and it is (D-230)
    unread: list = dataclasses.field(default_factory=list)     # osv-scanner: lockfiles of a kind it is not given (D-300)

    def record(self):
        out = {"version": self.version, "status": self.status, "reason": self.reason, "raw": self.raw,
               "stored": len(self.findings)}
        if self.databases:
            out["databases"] = self.databases
        if self.left_out:
            out["left_out"] = self.left_out
        if self.silenced:
            out["silenced"] = self.silenced
        if self.unread:
            out["unread"] = self.unread
        return out


def unbuilt(path, prefixes):
    """True when the repository path `path` is, or lies under, one of a profile's `unbuilt_lockfiles` (D-224)."""
    return any(path == p or path.startswith(p + "/") for p in prefixes)


def pacman_version(package):
    result = subprocess.run(["/usr/bin/pacman", "-Q", package], capture_output=True, text=True,
                            stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin", "LANG": "C.UTF-8"})
    return result.stdout.split()[1] if result.returncode == 0 and len(result.stdout.split()) == 2 else "unknown"


def safe_path(path):
    """A tree path that stays inside the export: relative, no `..`, no `.git` component."""
    parts = path.split("/")
    return bool(path) and not path.startswith("/") and all(p not in ("", ".", "..", ".git") for p in parts)


def saved_pages(paths):
    """The browser-saved pages among `paths`: `<name>.html` (or `.htm`) beside a `<name>_files/` directory, as "save
    page, complete" writes them. Returns {page: [the page and its files]}. A third party's page, not the project's
    code: gitleaks and deno lint flagged its keys and scripts as the project's (T-071, journal 0079). The names alone
    are no proof that a browser wrote them, so the sweep records each page and the gate does not pass one (D-230)."""
    paths = set(paths)
    pages = {}
    for path in paths:
        if os.path.splitext(path)[1] in (".html", ".htm"):
            files = sorted(q for q in paths if in_saved_page(q, [path]))
            if len(files) > 1:
                pages[path] = files
    return pages


# What an export writes at the most (D-230): a small object can unpack to gigabytes, and one can stand under many names.
# The largest own project holds 244 MB in 3,736 files, its largest file 35 MB (2026-12-22).
FILE_BYTES, TREE_BYTES = 100_000_000, 2_000_000_000
TOO_LARGE, UNWRITABLE = "too large", "cannot be written"
# What the file system answers for a name it cannot hold; any other error is the machine's and stops the export.
BAD_NAME = (errno.ENAMETOOLONG, errno.EINVAL, errno.EILSEQ, errno.EEXIST, errno.ENOTDIR, errno.EISDIR)


def _write_blobs(repo, blobs, dest):
    """Write (path, id, mode) blobs under `dest`, one at a time from one `git cat-file`. Returns the (path, why) of the
    names the file system cannot hold."""
    unread = []
    with tempfile.TemporaryFile() as wanted, tempfile.TemporaryFile() as stderr:
        wanted.write(b"".join(sha.encode() + b"\n" for _, sha, _ in blobs))
        wanted.seek(0)
        process = subprocess.Popen(["git", "-C", str(repo), "cat-file", "--batch"], env=gitrange.git_env(),
                                   stdin=wanted, stdout=subprocess.PIPE, stderr=stderr)
        try:
            for path, _, mode in blobs:
                header = process.stdout.readline().split()
                if len(header) != 3:
                    break
                left, out = int(header[2]), None
                try:
                    (dest / path).parent.mkdir(parents=True, exist_ok=True)
                    out = open(dest / path, "xb")
                except OSError as exc:
                    if exc.errno not in BAD_NAME:
                        raise FloorError(f"the scratch copy: {exc.strerror}") from None
                    unread.append((path, f"{UNWRITABLE}: {exc.strerror}"))
                with out or contextlib.nullcontext():
                    while left and (piece := process.stdout.read(min(left, 1 << 20))):
                        left -= len(piece)
                        if out:
                            out.write(piece)
                if left or process.stdout.read(1) != b"\n":
                    break
                if out and mode == "100755":
                    (dest / path).chmod(0o755)
            else:
                if process.wait() == 0:
                    return unread
        finally:
            process.stdout.close()
            process.kill()      # the git this call started, by its own handle; no effect on one that has ended
            process.wait()
        stderr.seek(0)
        raise FloorError(f"git cat-file: {stderr.read().decode(errors='replace').strip()[-200:] or 'cut short'}")


def export_tree(repo, pin, dest, keep=None, leave_saved=False):
    """Write the tree at `pin` into `dest` from git objects (no checkout, no attributes). Returns the unread list:
    (path, why) for symlinks, submodules, unsafe names and what is over the size caps. A path `keep` refuses is never
    written and not listed: the reviewer's copy leaves the author's claims out this way (D-109). With `leave_saved`, a
    browser-saved page and its files are not written either and the page is listed, SAVED_PAGE first in its why
    (T-071)."""
    listing = subprocess.run(["git", "-C", str(repo), "ls-tree", "-r", "-l", "-z", "--full-tree", pin],
                             env=gitrange.git_env(), capture_output=True, stdin=subprocess.DEVNULL)
    if listing.returncode != 0:
        raise FloorError(f"git ls-tree {pin}: {listing.stderr.decode(errors='replace').strip()[-200:]}")
    unread, blobs, total = [], [], 0
    for entry in listing.stdout.split(b"\0"):
        if not entry:
            continue
        meta, raw_path = entry.split(b"\t", 1)
        mode, kind, sha, size = meta.decode().split()
        path = raw_path.decode(errors="surrogateescape")
        if keep is not None and not keep(path):
            continue
        if not safe_path(path):
            unread.append((path, "unsafe path"))
        elif kind == "commit":
            unread.append((path, "submodule"))
        elif mode == "120000":
            unread.append((path, "symlink"))
        elif int(size) > FILE_BYTES or total + int(size) > TREE_BYTES:
            unread.append((path, f"{TOO_LARGE}: {int(size) / 1e6:.0f} MB"))
        else:
            total += int(size)
            blobs.append((path, sha, mode))
    if leave_saved:
        pages = saved_pages(path for path, _, _ in blobs)
        left = {q for files in pages.values() for q in files}
        blobs = [b for b in blobs if b[0] not in left]
        unread += [(page, f"{SAVED_PAGE}, {len(files)} file(s) not scanned") for page, files in sorted(pages.items())]
    return unread + (_write_blobs(repo, blobs, dest) if blobs else [])


def _env(scratch):
    """A scratch HOME and nothing of the owner's: no dotfile, no XDG config, no inherited tool variable. `go`, should a
    tool ever run it again, downloads neither a toolchain nor a module (D-212)."""
    home = scratch / "home"
    home.mkdir(exist_ok=True)
    return {"HOME": str(home), "PATH": "/usr/bin", "LANG": "C.UTF-8", "DENO_DIR": str(scratch / "deno"),
            "DENO_NO_UPDATE_CHECK": "1", "GOTOOLCHAIN": "local", "GOPROXY": "off"}


def _run(argv, cwd, env):
    """One tool run; (returncode, stdout, stderr tail). Never raises on a nonzero exit: most scanners exit 1 when
    they find something, so the parsed output decides. A tool that cannot start (not installed, not executable) is
    the returncode None too, so its check is recorded as failed and blocks the gate, never a crash that leaves an
    earlier sweep standing (C-7, journal 0051)."""
    try:
        result = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, timeout=TIMEOUT, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return None, "", f"timed out after {TIMEOUT}s"
    except OSError as exc:
        return None, "", f"cannot start {argv[0]}: {exc.strerror}"
    tail = _text(result.stderr).strip().splitlines()[-1:] or [""]
    return result.returncode, _text(result.stdout), tail[0][:300]


def _text(raw):
    """A tool's output as text. A byte that is not UTF-8 (a file name's) stays readable as Python's own names have it;
    shellcheck writes such a byte as an encoded surrogate, which is turned back into the byte first (D-230)."""
    raw = re.sub(rb"\xed([\xb2\xb3])([\x80-\xbf])", lambda m: bytes([m[1][0] - 0xB2 << 6 | m[2][0]]), raw)
    return raw.decode("utf-8", errors="surrogateescape")


def _json(text):
    try:
        return json.loads(text)
    except (json.JSONDecodeError, RecursionError, ValueError):   # untrusted tool output (Python KB, ingest.md)
        return None


def _files(tree, test):
    out = []
    for dirpath, dirnames, filenames in os.walk(tree):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for name in sorted(filenames):
            rel = os.path.relpath(os.path.join(dirpath, name), tree)
            if test(rel):
                out.append(rel)
    return out


def silenced(tree, files, directive, then=re.compile("")):
    """How many lines of `files` match `directive`, the comment that tells a tool to be quiet about code beside it, with
    `then` somewhere after it. A tool with no switch against it still obeys the comment, so its check says how often
    (D-230). Two patterns, because one with a gap between them is quadratic in the length of a line."""
    count = 0
    for rel in files:
        with contextlib.suppress(OSError), open(tree / rel, encoding="utf-8", errors="replace") as handle:
            count += sum(1 for line in handle if (at := directive.search(line)) and then.search(line, at.end()))
    return count


def _finding(check, tool, severity, file, line):
    return {"check": check, "tool": tool, "severity": severity, "file": file, "lines": [line[:300]]}


# --- gitleaks: the history up to the pin ---------------------------------------------------------------------------

def parse_gitleaks(leaks, line_of=None):
    """Every leak, but a prose hit (D-206) when `line_of(commit, file, line)` can read the line it names."""
    return [_finding("secrets", "gitleaks", "HIGH", leak.get("File", ""),
                     f"{leak.get('RuleID')} at line {leak.get('StartLine')}, commit {str(leak.get('Commit'))[:12]}")
            for leak in leaks if line_of is None or not prose_hit(leak, line_of)]


# D-206: gitleaks' generic-api-key took a config comment's list of key names (letters, digits) for a key. A hit is prose
# when its line is a comment and no long word in it looks like a key: a digit in it, or both cases of letters.
COMMENT = re.compile(r"\s*(#|//|;|--|/\*|\*)")
LONG_WORD = re.compile(r"[A-Za-z0-9+/=_.-]{10,}")


def _keylike(word):
    letters = "".join(c for c in word if c.isalpha())
    return any(c.isdigit() for c in word) or letters not in (letters.lower(), letters.upper())


def prose_hit(leak, line_of):
    """A generic-api-key hit on a comment line with no key-like word (D-206). A line that cannot be read is no prose."""
    if leak.get("RuleID") != "generic-api-key":
        return False
    text = line_of(str(leak.get("Commit") or ""), str(leak.get("File") or ""), leak.get("StartLine") or 0)
    if not text or not COMMENT.match(text):
        return False
    return not any(_keylike(word) for word in LONG_WORD.findall(text))


def line_at(repo, commit, path, number):
    """Line `number` (1-based) of `path` at `commit`, from git objects with no filter or text converter; "" when it
    cannot be read."""
    if not re.fullmatch(r"[0-9a-f]{7,64}", commit) or not path or number < 1:
        return ""
    result = subprocess.run(["git", "-C", str(repo), "cat-file", "blob", f"{commit}:{path}"], env=gitrange.git_env(),
                            capture_output=True, stdin=subprocess.DEVNULL, check=False)
    if result.returncode != 0:
        return ""
    lines = result.stdout.decode(errors="replace").split("\n")
    return lines[number - 1] if number <= len(lines) else ""


GITLEAKS_DEFAULT = "[extend]\nuseDefault = true\n"


def gitleaks_command(repo, scratch, report, *mode):
    """gitleaks over `repo` with the project unable to silence it (S13, journal 0048): a pinned default config beats
    its `.gitleaks.toml`, `--ignore-gitleaks-allow` its inline comments, and the scan runs from an empty directory with
    git pointed at the repo by GIT_DIR, since gitleaks reads `.gitleaksignore` from the scanned and the working
    directory whatever `--gitleaks-ignore-path` says. Attributes are read from the empty tree: a `.gitattributes` line
    such as `*.env -diff` made git print "Binary files differ" in place of the secret (D-232). Returns (argv, cwd, the
    GIT_ variables to add)."""
    pinned = scratch / "gitleaks-pinned"
    empty = pinned / "empty"
    empty.mkdir(parents=True, exist_ok=True)
    (pinned / "gitleaks.toml").write_text(GITLEAKS_DEFAULT)
    git_dir, top = gitrange.locations(repo)
    argv = [str(BIN / "gitleaks"), "git", *mode, "--redact", "--no-banner", "--config", str(pinned / "gitleaks.toml"),
            "--gitleaks-ignore-path", str(empty), "--ignore-gitleaks-allow", "--report-format", "json",
            "--report-path", str(report), str(empty)]
    return argv, empty, {"GIT_DIR": git_dir, "GIT_WORK_TREE": top, "GIT_ATTR_SOURCE": gitrange.empty_tree(repo)}


def in_saved_page(path, pages):
    """`path` is one of `pages` (browser-saved pages) or under one's `<name>_files/` directory."""
    return path in pages or any(path.startswith(os.path.splitext(page)[0] + "_files/") for page in pages)


def run_gitleaks(repo, pin, scratch, env, pages=()):
    """gitleaks over the history up to `pin`; a leak in a browser-saved page at the pin (`pages`) or in its files is
    counted, not stored (T-071)."""
    check = Check("gitleaks", pacman_version("gitleaks"))
    report = scratch / "gitleaks.json"
    argv, cwd, located = gitleaks_command(repo, scratch, report, f"--log-opts={pin}")
    git_env = dict(env, **{k: v for k, v in gitrange.git_env().items() if k.startswith("GIT_")}, **located)
    rc, _, err = _run(argv, cwd, git_env)
    leaks = _json(report.read_text()) if report.exists() else None
    if rc not in (0, 1) or not isinstance(leaks, list):
        check.status, check.reason = "failed", f"exit {rc}: {err}"
        return check
    check.raw = len(leaks)
    check.findings = [f for f in parse_gitleaks(leaks, lambda c, p, n: line_at(repo, c, p, n))
                      if not in_saved_page(f["file"], pages)]
    return check


# --- osv-scanner: every lockfile, offline databases ----------------------------------------------------------------

def cvss_severity(score):
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "MEDIUM"          # no score published: neither dropped nor raised
    return "CRITICAL" if value >= 9 else "HIGH" if value >= 7 else "MEDIUM" if value >= 4 else "LOW"


def _informational(vuln):
    """RustSec's `informational` kind (unmaintained, unsound, notice), or None for a vulnerability proper."""
    affected = (vuln.get("affected") or [{}])[0]
    return (affected.get("database_specific") or {}).get("informational")


def parse_osv(data, tree):
    """One finding per vulnerability group. Severity from its CVSS score; a group made only of "unmaintained"
    notices is LOW (a maintenance risk, no known flaw)."""
    out = []
    for result in data.get("results", []):
        lockfile = os.path.relpath(result.get("source", {}).get("path", ""), tree)
        for package in result.get("packages", []):
            name = package.get("package", {}).get("name", "?")
            version = package.get("package", {}).get("version", "?")
            vulns = {v.get("id"): v for v in package.get("vulnerabilities", [])}
            for group in package.get("groups", []):
                ids = sorted(set(group.get("aliases") or group.get("ids") or []))
                kinds = {_informational(vulns.get(i, {})) for i in group.get("ids", [])}
                severity = "LOW" if kinds == {"unmaintained"} else cvss_severity(group.get("max_severity"))
                finding = _finding("advisories", "osv-scanner", severity, lockfile,
                                   f"{name}@{version}: {', '.join(ids)}")
                # D-223: the store matches the advisory by these, so an alias added later keeps the finding
                finding["advisories"] = sorted(set(ids) | set(group.get("ids") or []))
                out.append(finding)
    return out


def declares_no_dependency(path):
    """True when a pyproject.toml says outright that nothing is installed with it, so there is nothing to lock (D-227):
    a [project] table with no dependency, extra or dependency group, none left to the build backend (`dynamic`), and no
    [tool.*] table that lists any. Anything else, a file that does not parse included, is False: the finding stays."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return False
    project, tool = data.get("project"), data.get("tool", {})
    if not isinstance(project, dict) or not isinstance(tool, dict) or not isinstance(project.get("dynamic", []), list):
        return False
    listed = [project.get("dependencies"), project.get("optional-dependencies"), data.get("dependency-groups")]
    dynamic = any(name in project.get("dynamic", []) for name in ("dependencies", "optional-dependencies"))
    tools = [t for t in tool.values() if isinstance(t, dict)]
    return not any(listed) and not dynamic and not any("depend" in key or key == "group" for t in tools for key in t)


def other_lockfile(path):
    """Whether a file's name says that it pins packages for a tool that `LOCKFILES` does not know (D-300)."""
    name = path.rsplit("/", 1)[-1]
    return name not in LOCKFILES and PINS.fullmatch(name) is not None


def kind(path):
    """How a printed line calls a lockfile: a name that only looks like a lockfile's is its author's text, and a session of a
    model may read the line (D-065, D-302)."""
    name = path.rsplit("/", 1)[-1]
    return name if name in (*LOCKFILES, "deno.lock", "go.sum", "go.work.sum") else "another kind of lockfile"


def missing_lockfiles(tree, left_out=()):
    """D-071: a manifest with no lockfile beside it or in a parent directory (a workspace root) is a finding; one under
    the profile's unbuilt lockfiles (`left_out`, D-224) is not, nor a pyproject.toml with nothing to lock (D-227)."""
    out = []
    for rel in _files(tree, lambda p: os.path.basename(p) in MANIFESTS and not VENDORED.search(p)
                      and not unbuilt(p, left_out)):
        locks = MANIFESTS[os.path.basename(rel)]
        d = pathlib.Path(rel).parent
        if os.path.basename(rel) == "pyproject.toml" and declares_no_dependency(tree / rel):
            continue
        if not any((tree / parent / lock).exists() for parent in (d, *d.parents) for lock in locks):
            out.append(_finding("advisories", "fuguhiki", "MEDIUM", rel, f"{rel} has no lockfile ({' / '.join(locks)})"))
    return out


def database_dates(cache):
    """{ecosystem: the UTC date its offline database was downloaded} for every database in the cache: a result is no
    fresher than these (C-2, journal 0051)."""
    return {z.parent.name: datetime.datetime.fromtimestamp(z.stat().st_mtime, datetime.UTC).strftime("%Y-%m-%d")
            for z in sorted(pathlib.Path(cache).rglob("all.zip"))}


def run_osv(tree, scratch, env, cache, left_out=()):
    """`left_out` is the profile's `unbuilt_lockfiles` (D-224): lockfiles nothing builds, which this check names in
    `check.left_out` and does not scan; gitleaks and the other checks still read those directories."""
    check = Check("osv-scanner", pacman_version("osv-scanner"))
    lockfiles = _files(tree, lambda p: os.path.basename(p) in LOCKFILES and not VENDORED.search(p))
    check.left_out = [lock for lock in lockfiles if unbuilt(lock, left_out)]
    lockfiles = [lock for lock in lockfiles if not unbuilt(lock, left_out)]
    check.unread = sorted(_files(tree, lambda p: other_lockfile(p) and not VENDORED.search(p) and not unbuilt(p, left_out)))
    unpinned = missing_lockfiles(tree, left_out)
    if not lockfiles:
        check.status, check.findings = "nothing", unpinned
        check.reason = "no lockfile" + " it reads" * bool(check.unread) + \
            (f" ({len(check.left_out)} left out as unbuilt, D-224)" if check.left_out else "")
        return check
    # No call analysis (D-212): Go's runs `go` outside the sandbox, which fetches modules and, under Arch's
    # GOTOOLCHAIN=auto, a toolchain a go.mod names; Rust's runs build scripts. The advisories found are the same.
    # An empty config of ours: without one, an `osv-scanner.toml` beside a lockfile takes advisories out (D-230).
    config = scratch / "osv-pinned.toml"
    config.write_text("")
    argv = [str(BIN / "osv-scanner"), "scan", "source", "--offline-vulnerabilities", "--download-offline-databases",
            "--config", str(config), "--no-resolve", "--no-call-analysis=go", "--no-call-analysis=rust",
            "--format", "json"]
    for lock in lockfiles:
        argv += ["-L", str(tree / lock)]
    rc, out, err = _run(argv, scratch, dict(env, OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=str(cache)))
    data = _json(out)
    if rc not in (0, 1) or not isinstance(data, dict):
        check.status, check.reason = "failed", f"exit {rc}: {err}"
        return check
    found = parse_osv(data, tree)
    check.raw = len(found)
    check.findings = found + unpinned
    check.databases = database_dates(cache)
    return check


# --- zizmor and actionlint: CI workflows ---------------------------------------------------------------------------

ZIZMOR_SEVERITY = {"Unknown": "LOW", "Informational": "LOW", "Low": "LOW", "Medium": "MEDIUM", "High": "HIGH"}


ZIZMOR_DROPPED = ("anonymous-definition", "concurrency-limits")   # fire on nearly every workflow (D-129)


def parse_zizmor(items):
    """zizmor runs from the tree root over `.`, so its paths are relative to it once `./` is cut (the finding ids of
    the sweeps before D-129 had no `./`). Vendored copies and the dropped audits are not kept."""
    out = []
    for item in items:
        if item.get("ident") in ZIZMOR_DROPPED:
            continue
        location = (item.get("locations") or [{}])[0]
        path = ((location.get("symbolic") or {}).get("key") or {}).get("Local", {}).get("verbatim_path", "")
        path = path.removeprefix("./")
        if VENDORED.search(path):
            continue
        concrete = location.get("concrete") or {}
        row = ((concrete.get("location") or {}).get("start_point") or {}).get("row", -1) + 1
        severity = ZIZMOR_SEVERITY.get((item.get("determinations") or {}).get("severity"), "MEDIUM")
        feature = " ".join(str(concrete.get("feature", "")).split())
        out.append(_finding("ci-workflows", "zizmor", severity, path,
                            f"{item.get('ident')} at line {row}: {feature}"))
    return out


def _zizmor_input(rel):
    name = os.path.basename(rel)
    return (rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml"))
            or name in ("action.yml", "action.yaml") or rel in (".github/dependabot.yml", ".github/dependabot.yaml"))


def run_zizmor(tree, scratch, env):
    """Every input zizmor reads (workflows, composite actions, Dependabot's config; `.gitignore` not honoured, since
    the tree holds only what git tracks) with its widest persona (D-129, C-3: the default one hid 7 classes). Neither
    the tree's `zizmor.yml` nor its ignore comments count (D-230)."""
    check = Check("zizmor", pacman_version("zizmor"))
    if not _files(tree, lambda p: _zizmor_input(p) and not VENDORED.search(p)):
        check.status, check.reason = "nothing", "no workflow, action or Dependabot config"
        return check
    rc, out, err = _run([str(BIN / "zizmor"), "--offline", "--no-config", "--no-ignores", "--persona", "auditor",
                         "--collect", "all", "--format", "json", "."], tree, env)
    items = _json(out)
    if not isinstance(items, list):
        check.status, check.reason = "failed", f"exit {rc}: {err}"
        return check
    check.raw = len(items)
    check.findings = parse_zizmor(items)
    return check


def parse_actionlint(errors):
    return [_finding("ci-workflows", "actionlint", "MEDIUM" if e.get("kind") == "expression" else "LOW",
                     e.get("filepath", ""), f"{e.get('kind')} at line {e.get('line')}: {e.get('message', '')}")
            for e in errors]


def run_actionlint(tree, scratch, env):
    check = Check("actionlint", pacman_version("actionlint"))
    files = _files(tree, lambda p: p.startswith(".github/workflows/") and p.endswith((".yml", ".yaml")))
    if not files:
        check.status, check.reason = "nothing", "no workflow file"
        return check
    rc, out, err = _run([str(BIN / "actionlint"), "-format", "{{json .}}", *files], tree, env)
    errors = _json(out) if out.strip() else []
    if rc not in (0, 1) or not isinstance(errors, list):
        check.status, check.reason = "failed", f"exit {rc}: {err}"
        return check
    check.raw = len(errors)
    check.findings = parse_actionlint(errors)
    return check


# --- shellcheck and deno lint: scripts and JS/TS -------------------------------------------------------------------

SHELLCHECK_SEVERITY = {"error": "MEDIUM", "warning": "LOW"}


RISKY_COMMANDS = ("rm", "cp", "mv", "eval", "chmod", "chown", "ln", "dd", "xargs")   # SC2086 kept on these (D-130)
_COMMAND_SPLIT = re.compile(r"\$\(|`|\|\||&&|[;|&(]|\b(?:then|do|else)\b")
_PREFIX_WORDS = ("sudo", "env", "exec", "command", "nice", "nohup", "time")


def command_at(text, column):
    """The command word of the simple command that holds `column` (1-based) of a shell line: the first word of the
    last segment before it, past prefixes such as `sudo` and `VAR=value` assignments. A heuristic over the text: an
    expansion that reaches a command through a function or a variable is not seen."""
    segment = _COMMAND_SPLIT.split(text[:max(column - 1, 0)])[-1]
    for word in segment.split():
        if word in _PREFIX_WORDS or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=\S*", word):
            continue
        return word.rsplit("/", 1)[-1]
    return ""


# SC1007 `VAR= cmd`, an empty assignment for one command, the intended form (T-071); SC2034 a variable set and never
# read (a typo's use side is SC2154, still stored) and SC2054 commas in an array element, neither a security reading
# (D-206, blik's answers of 2026-11-24).
DROPPED_CODES = (1007, 2034, 2054)


def _kept(comment, line_text, posix=False):
    if comment.get("code") in DROPPED_CODES or (posix and comment.get("code") == 1087):
        return None   # SC1087 in a POSIX sh script: `$x[*]` is a bracket class there, not an array (T-071)
    if comment.get("level") in SHELLCHECK_SEVERITY:
        return SHELLCHECK_SEVERITY[comment["level"]]
    if comment.get("code") == 2086 and command_at(line_text(comment), comment.get("column") or 1) in RISKY_COMMANDS:
        return "LOW"   # an unquoted expansion reaching a risky command (C-4, D-130)
    return None


def parse_shellcheck(comments, tree=None):
    """Errors and warnings, and SC2086 (info) on a line whose command is a risky one; the line, and the shebang that
    says a script is POSIX sh, are read from `tree`."""
    texts = {}

    def lines_of(c):
        if tree is None:
            return []
        if c.get("file") not in texts:
            try:
                texts[c.get("file")] = (pathlib.Path(tree) / c.get("file", "")).read_text(errors="replace").split("\n")
            except OSError:
                texts[c.get("file")] = []
        return texts[c.get("file")]

    def line_text(c):
        lines, n = lines_of(c), c.get("line") or 0
        return lines[n - 1] if 0 < n <= len(lines) else ""

    out = []
    for c in comments:
        lines = lines_of(c)
        severity = _kept(c, line_text, posix=bool(lines and POSIX_SHEBANG.match(lines[0])))
        if severity:
            out.append(_finding("shell", "shellcheck", severity, c.get("file", ""),
                                f"SC{c.get('code')} at line {c.get('line')}: {c.get('message', '')}"))
    return out


def _is_shell(tree, rel):
    if rel.endswith((".sh", ".bash")):
        return True
    try:
        with open(tree / rel, "rb") as handle:
            return bool(SHELL_SHEBANG.match(handle.read(64)))
    except OSError:
        return False


SHELLCHECK_QUIET = re.compile(r"#\s*shellcheck(?=\s)"), re.compile(r"\sdisable=")
DENO_QUIET = re.compile(r"(?://|/\*)\s*deno-lint-ignore")


def run_shellcheck(tree, scratch, env):
    """shellcheck over every script. `--norc`: a `.shellcheckrc` in the tree, or above it in the temp directory, could
    switch every rule off. `--`: a script named like an option is a script (D-230)."""
    check = Check("shellcheck", pacman_version("shellcheck"))
    files = _files(tree, lambda p: not VENDORED.search(p) and _is_shell(tree, p))
    if not files:
        check.status, check.reason = "nothing", "no shell script"
        return check
    rc, out, err = _run([str(BIN / "shellcheck"), "--norc", "-f", "json", "--", *files], tree, env)
    comments = _json(out)
    if rc not in (0, 1) or not isinstance(comments, list):
        check.status, check.reason = "failed", f"exit {rc}: {err}"
        return check
    check.raw = len(comments)
    check.findings = parse_shellcheck(comments, tree)
    check.silenced = silenced(tree, files, *SHELLCHECK_QUIET)
    return check


def parse_deno(data, tree):
    out = []
    for d in data.get("diagnostics", []):
        if d.get("code") not in DENO_SECURITY:
            continue
        name = d.get("filename", "")
        name = os.path.relpath(name[len("file://"):], tree) if name.startswith("file://") else name
        line = ((d.get("range") or {}).get("start") or {}).get("line")
        out.append(_finding("js-ts", "deno lint", "MEDIUM", name, f"{d.get('code')} at line {line}: {d.get('message')}"))
    return out


def run_deno(tree, scratch, env, own=False):
    """deno lint's security rules over the tree's JS and TS, inside the sandbox with `--no-config` (D-210): the flag
    keeps the tree's `deno.json` and its lint plugins from loading, and the sandbox leaves a slipped flag no network
    and nothing of the host to write. A fork's tree with a `deno.json` is still refused (D-086, and the fork's own
    D-008); an own project's is linted."""
    check = Check("deno lint", pacman_version("deno"))
    files = _files(tree, lambda p: p.endswith((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")) and not VENDORED.search(p))
    if not files:
        check.status, check.reason = "nothing", "no JS/TS file"
        return check
    configs = _files(tree, lambda p: os.path.basename(p) in DENO_REFUSE)
    if configs and not own:
        check.status, check.reason = "refused", f"tree holds {configs[0]} (D-086)"
        return check
    binary = BIN / "deno"
    if not os.access(binary, os.X_OK):
        check.status, check.reason = "failed", f"cannot start {binary}: not installed"
        return check
    try:   # the sandbox shows only /usr and /etc: a link in another BIN is followed to its target
        argv = sandbox.lint_argv(tree, [os.path.realpath(binary), "lint", "--no-config", "--json",
                                        f"--rules-include={','.join(DENO_SECURITY)}", "."],
                                 setenv=(("DENO_NO_UPDATE_CHECK", "1"),))
    except sandbox.SandboxError as exc:
        check.status, check.reason = "failed", str(exc)
        return check
    rc, out, err = _run(argv, scratch, env)
    data = _json(out)
    if rc not in (0, 1) or not isinstance(data, dict):
        check.status, check.reason = "failed", f"exit {rc}: {err}"
        return check
    check.raw = len(data.get("diagnostics", []))
    check.findings = parse_deno(data, sandbox.TREE)
    check.silenced = silenced(tree, files, DENO_QUIET)
    return check


def parse_eslint(data):
    """(findings, skipped). A message of the three rules is a finding; a file eslint could not parse is a LOW finding,
    since its eval forms went unchecked (S14: it exits 1 like a hit, only `fatal` tells). Any other message without
    a rule is eslint skipping a file it was meant to read, which fails the check (S14 run 1: "outside of base path",
    exit 0)."""
    findings, skipped = [], []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        name = os.path.relpath(str(entry.get("filePath", "")), sandbox.TREE)
        for m in entry.get("messages") or []:
            rule, line = m.get("ruleId"), m.get("line")
            if rule in ESLINT_RULES:
                findings.append(_finding("js-ts", "eslint", "MEDIUM", name,
                                         f"{rule} at line {line}: {m.get('message')}"))
            elif m.get("fatal"):
                findings.append(_finding("js-ts", "eslint", "LOW", name,
                                         f"not parsed, its eval forms unchecked: line {line}: {m.get('message')}"))
            elif rule is None:
                skipped.append(f"{name}: {m.get('message')}")
    return findings, skipped


def run_eslint(tree, scratch, env):
    """eslint's three core eval rules over the tree's JS (D-132), inside the sandbox (S14 run 2): the flags keep the
    tree's config and plugins from loading, and the sandbox leaves a slipped flag no network and nothing of the host
    to write. `.ts` stays with deno lint."""
    check = Check("eslint", pacman_version("eslint"))
    if not _files(tree, lambda p: p.endswith((".js", ".mjs", ".cjs", ".jsx")) and not VENDORED.search(p)):
        check.status, check.reason = "nothing", "no JS file"
        return check
    binary = BIN / "eslint"
    if not os.access(binary, os.X_OK):
        check.status, check.reason = "failed", f"cannot start {binary}: not installed"
        return check
    try:   # the sandbox shows only /usr and /etc: a link in another BIN (C-7's) is followed to its target
        argv = sandbox.lint_argv(tree, [os.path.realpath(binary), *ESLINT_ARGS])
    except sandbox.SandboxError as exc:
        check.status, check.reason = "failed", str(exc)
        return check
    rc, out, err = _run(argv, scratch, env)
    data = _json(out)
    if rc not in (0, 1) or not isinstance(data, list):
        check.status, check.reason = "failed", f"exit {rc}: {err}"
        return check
    check.findings, skipped = parse_eslint(data)
    check.raw = sum(len(e.get("messages") or []) for e in data if isinstance(e, dict))
    if skipped:
        check.status, check.reason = "failed", f"eslint skipped {len(skipped)} file(s), first {skipped[0][:200]}"
    return check


def ran_tools(checks):
    """{finding tool: version} for the checks that ran or had nothing to scan: a finding of one of these tools that this
    sweep did not report is gone (D-114). The lockfile rule's findings (tool `fuguhiki`) come with osv-scanner."""
    out = {}
    for check in checks:
        if check.status in ("ran", "nothing"):
            out[check.tool] = check.version
            if check.tool == "osv-scanner":
                out["fuguhiki"] = check.version
    return out


@dataclasses.dataclass
class Sweep:
    sha: str
    unread: list
    checks: list
    new: int = 0
    fixed: int = 0
    reopened: int = 0
    merged: int = 0     # rows of one advisory under two alias lists, joined before the sweep (D-223)
    unbuilt: int = 0    # open rows of an unbuilt lockfile, accepted by the profile (D-224)


UNBUILT_REASON = "left out of the dependency scan by the profile's unbuilt_lockfiles: nothing builds it (D-224)"


def sweep(st, prof, pin, run_floor=None):
    """One floor sweep of a profiled project into the store: every finding recorded, the sweep marked, and for an own
    project (not a fork) the findings it no longer reports closed and the fixed ones it reports again reopened (D-114).
    A fork's statuses stay with its workbench's confirm rescans (D-106). An own project's open dependency finding in
    a lockfile or manifest its profile names unbuilt is accepted with the reason, never closed as fixed (D-224)."""
    run_floor = run_floor or run
    sha, unread, checks = run_floor(prof.repo, pin, st.root.parent / "cache" / "osv", own=not prof.fork,
                                    unbuilt=tuple(prof.unbuilt_lockfiles))
    merged = st.merge_alias_splits(prof.name)
    before = {r["id"]: r["status"] for r in st.findings(prof.name)}
    result, seen = Sweep(sha, unread, checks, merged=len(merged)), set()
    for check in checks:
        for finding in check.findings:
            row = st.record(prof.name, dict(finding, tool_version=check.version), reopen=not prof.fork)
            seen.add(row["id"])
            result.new += row["id"] not in before
            result.reopened += before.get(row["id"]) == "fixed" and row["status"] == "open"
    if not prof.fork:
        for row in st.findings(prof.name):
            if (row["status"] == "open" and row["check"] == "advisories" and row["tool"] in ("osv-scanner", "fuguhiki")
                    and unbuilt(row["file"], prof.unbuilt_lockfiles)):
                st.set_status(prof.name, row["id"], "accepted", UNBUILT_REASON)
                result.unbuilt += 1
        result.fixed = len(st.close_unreported(prof.name, ran_tools(checks), seen, sha))
    st.mark_sweep(prof.name, pin=sha, checks={c.tool: c.record() for c in checks},
                  unread=collections.Counter(why.split(",")[0].split(":")[0] for _, why in unread))
    return result


def run(repo, pin, cache, own=False, unbuilt=()):
    """Every floor check over `repo` at `pin`. Returns (resolved pin, unread list, checks). The scratch tree is
    removed afterwards; `cache` keeps the osv-scanner databases between runs (D-072). `own` is an own project, not a
    fork: deno lint then reads a tree that holds a `deno.json` (D-210). `unbuilt` is the profile's
    `unbuilt_lockfiles`, which the dependency scan alone leaves out (D-224)."""
    repo = pathlib.Path(repo).resolve()
    try:
        sha = gitrange.resolve(repo, pin)
    except gitrange.GitError as exc:
        raise FloorError(str(exc)) from None
    pathlib.Path(cache).mkdir(parents=True, exist_ok=True)
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-floor-"))
    try:
        tree = scratch / "tree"
        tree.mkdir()
        unread = export_tree(repo, sha, tree, leave_saved=True)
        pages = [path for path, why in unread if why.startswith(SAVED_PAGE)]
        env = _env(scratch)
        checks = [run_gitleaks(repo, sha, scratch, env, pages),
                  run_osv(tree, scratch, env, pathlib.Path(cache), left_out=unbuilt),
                  run_zizmor(tree, scratch, env), run_actionlint(tree, scratch, env),
                  run_shellcheck(tree, scratch, env), run_deno(tree, scratch, env, own=own),
                  run_eslint(tree, scratch, env)]
        return sha, unread, checks
    finally:
        cleanup.remove_tree(scratch)
