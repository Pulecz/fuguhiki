"""The `git-range` adapter: a commit range to review units (DESIGN 8: D-026, D-038).

One unit per commit in `base..head`, merges included. The material is what `git show` prints for the commit, read so
that nothing in the audited tree can steer it: its `.gitattributes` and `.mailmap` are ignored, no text converter or
external diff runs, and the owner's git config is replaced (S5 measured each of these against a plain `git show`).
The checkout is only read. Size is bounded twice: a unit over the unit cap is not read at all, and the rest is cut
into chunks at `diff --git` boundaries. Anything not read is listed in `unread`, so the unit can never be CLEAN
(principle 4).
"""
import dataclasses
import os
import re
import subprocess
import tempfile

# Caps from the 2026-06-18 sweep (S5, results/sizes.json): 46 of 1,559 commits are chunked, 4 are left unread.
CHUNK_BYTES = 128_000
UNIT_BYTES = 1_000_000

# The `git show` shape S5 passed (D-038). `--cc` is not used: together with `--stat` it prints no patch at all.
SHOW_FLAGS = (
    "--no-ext-diff", "--no-textconv", "--no-color", "--no-mailmap", "--no-show-signature", "--no-notes", "-M",
    "--format=fuller", "--stat", "--patch", "--diff-merges=dense-combined",
)

# A section of the patch starts at one of these. Diff body lines start with ' ', '+', '-', '@' or '\\', git quotes
# any path with a control character in it, and --format=fuller indents the message, so a line that starts with one
# of these at column 0 can only be a section header.
SECTION_STARTS = (b"diff --git ", b"diff --cc ", b"diff --combined ")

# Why something was not read.
BINARY = "binary"
OVER_CHUNK = "section over the chunk limit"
HEADER_OVER_CHUNK = "header over the chunk limit"
OVER_UNIT = "unit over the size cap"


class GitError(RuntimeError):
    """git failed or refused a revision; the range is not audited (principle 5)."""


@dataclasses.dataclass
class Unread:
    """One thing the review will not see: a section's header line as git printed it (or the commit), why, its size.

    An over-chunk text section is still scanned deterministically for URL hosts (T-043, D-090): `checked` says it
    was, `urls` counts the URLs on its added lines, `new_hosts` are hosts on added lines that no removed line names.
    The section stays unread by the model (principle 4); this only tells the owner where to look."""

    what: str
    reason: str
    size: int
    checked: bool = False
    urls: int = 0
    new_hosts: tuple = ()


@dataclasses.dataclass
class Unit:
    """One commit's material.

    `header` is the commit, author, dates, message and stat. Each chunk is whole `diff --git` sections and is reviewed
    with the header in front; header plus chunk is at most the chunk limit, counted in git's bytes. A unit with no
    readable section has one empty chunk, so its header is still reviewed. An oversize unit has no chunks, and `size` is then
    only a lower bound: reading stopped one byte past the cap.
    """

    commit: str
    size: int
    header: str
    chunks: list = dataclasses.field(default_factory=list)
    unread: list = dataclasses.field(default_factory=list)

    @property
    def oversize(self):
        return any(u.reason == OVER_UNIT for u in self.unread)


def git_env(source=None):
    """HOME, PATH, LANG, with the owner's git config replaced, no optional lock taken and no terminal prompt (D-038).

    Nothing else passes: an inherited GIT_DIR, GIT_EXTERNAL_DIFF or GIT_CONFIG_* would redirect or reshape git.
    GIT_TERMINAL_PROMPT=0: a remote that answers 401 (GitHub does for a missing repo) fails at once instead of asking
    for a username on the owner's terminal (T-097).
    """
    source = os.environ if source is None else source
    for key in ("HOME", "PATH"):
        if not source.get(key):
            raise GitError(f"cannot run git without {key} in the environment")
    return {
        "HOME": source["HOME"], "PATH": source["PATH"], "LANG": source.get("LANG") or "C.UTF-8",
        "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
    }


def _git(repo, *args):
    result = subprocess.run(["git", "-C", str(repo), *args], env=git_env(), capture_output=True)
    if result.returncode != 0:
        tail = result.stderr.decode(errors="backslashreplace").strip().splitlines()[-1:] or [""]
        raise GitError(f"git {args[0]} exited {result.returncode}: {tail[0]}")
    return result.stdout.decode(errors="backslashreplace")


def resolve(repo, rev):
    """A revision to a full commit id. `--end-of-options` keeps a rev such as `--all` from being read as an option."""
    if not rev:
        raise GitError("empty revision")
    return _git(repo, "rev-parse", "--verify", "--end-of-options", f"{rev}^{{commit}}").strip()


def locations(repo):
    """(the git directory, the top of the work tree), both absolute, for a tool that must find the repo through
    GIT_DIR and GIT_WORK_TREE while it runs elsewhere."""
    return (_git(repo, "rev-parse", "--absolute-git-dir").strip(),
            _git(repo, "rev-parse", "--show-toplevel").strip())


def commits(repo, base, head):
    """Commit ids in `base..head`, parents before children, merges included (D-038)."""
    spec = f"{resolve(repo, base)}..{resolve(repo, head)}"
    return _git(repo, "rev-list", "--topo-order", "--reverse", spec).split()


def empty_tree(repo):
    """The empty tree's id in this repo's hash. Nothing is written (no -w)."""
    return _git(repo, "hash-object", "-t", "tree", "/dev/null").strip()


def _show(repo, sha, tree, cap):
    """git's bytes for one commit, at most cap + 1 of them: the reading stops there, whatever the commit's size."""
    command = ["git", "-C", str(repo), "--no-pager", f"--attr-source={tree}", "show", *SHOW_FLAGS,
               "--end-of-options", sha]
    with tempfile.TemporaryFile() as stderr:  # a file, not a pipe: a chatty stderr cannot stall the stdout read
        process = subprocess.Popen(command, env=git_env(), stdout=subprocess.PIPE, stderr=stderr)
        with process.stdout:
            data = process.stdout.read(cap + 1)
        if len(data) > cap:
            process.kill()  # the git this call started, by its own handle
            process.wait()
            return data
        if process.wait() != 0:
            stderr.seek(0)
            tail = stderr.read().decode(errors="backslashreplace").strip().splitlines()[-1:] or [""]
            raise GitError(f"git show {sha} exited {process.returncode}: {tail[0]}")
        return data


def split(data):
    """git show's bytes to (header, sections). Lines are split on \\n only: a \\r inside a diff line cannot start a
    section."""
    starts, offset = [], 0
    for line in data.split(b"\n"):
        if line.startswith(SECTION_STARTS):
            starts.append(offset)
        offset += len(line) + 1
    if not starts:
        return data, []
    bounds = starts + [len(data)]
    return data[:starts[0]], [data[a:b] for a, b in zip(bounds, bounds[1:])]


_URL_HOST = re.compile(rb"https?://([A-Za-z0-9.\-]+)", re.IGNORECASE)


def host_scan(section):
    """(URLs on added lines, sorted hosts on added lines that no removed line names) for one diff section's bytes."""
    added, removed, urls = set(), set(), 0
    for line in section.split(b"\n"):
        if line.startswith(b"+") and not line.startswith(b"+++"):
            hosts = [h.lower() for h in _URL_HOST.findall(line)]
            urls += len(hosts)
            added.update(hosts)
        elif line.startswith(b"-") and not line.startswith(b"---"):
            removed.update(h.lower() for h in _URL_HOST.findall(line))
    return urls, tuple(sorted(h.decode("ascii", "replace") for h in added - removed))


def _first_line(section):
    return section.split(b"\n", 1)[0].decode(errors="backslashreplace")


def _is_binary(section):
    return any(line.startswith(b"Binary files ") and line.endswith(b" differ") for line in section.split(b"\n"))


def _text(data):
    return data.decode(errors="backslashreplace")  # bytes that are not UTF-8 stay visible as \xNN (D-038)


def unit(repo, sha, chunk_bytes=CHUNK_BYTES, unit_bytes=UNIT_BYTES, tree=None):
    """One commit's material, chunked; what is not read is listed (principle 4)."""
    data = _show(repo, sha, tree or empty_tree(repo), unit_bytes)
    if len(data) > unit_bytes:
        header, sections = split(data)
        # The header is kept for the report only when it ended before the cut; nothing of an oversize unit is reviewed.
        return Unit(sha, len(data), _text(header) if sections else "", [], [Unread(sha, OVER_UNIT, len(data))])

    header, sections = split(data)
    budget = chunk_bytes - len(header)
    if budget <= 0:
        return Unit(sha, len(data), _text(header), [], [Unread(sha, HEADER_OVER_CHUNK, len(header))])

    chunks, current, used, unread = [], [], 0, []
    for section in sections:
        if len(section) > budget:
            urls, new_hosts = (0, ()) if _is_binary(section) else host_scan(section)
            unread.append(Unread(_first_line(section), OVER_CHUNK, len(section), not _is_binary(section), urls,
                                 new_hosts))
            continue
        if _is_binary(section):  # the "Binary files ... differ" line still goes to the reviewer
            unread.append(Unread(_first_line(section), BINARY, len(section)))
        if used + len(section) > budget:
            chunks.append(b"".join(current))
            current, used = [], 0
        current.append(section)
        used += len(section)
    if current:
        chunks.append(b"".join(current))
    if not chunks:  # no section, or none readable: the header is still reviewed
        chunks = [b""]
    return Unit(sha, len(data), _text(header), [_text(c) for c in chunks], unread)


def units(repo, base, head, chunk_bytes=CHUNK_BYTES, unit_bytes=UNIT_BYTES):
    """Every unit of `base..head`, oldest first."""
    tree = empty_tree(repo)
    for sha in commits(repo, base, head):
        yield unit(repo, sha, chunk_bytes, unit_bytes, tree)
