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

# A project's own .gitmodules can say `ignore = all` for a submodule, and then git leaves it out of every diff and says
# nothing: a commit that leads it to other code looked empty (D-270). Every git diff, show and diff-tree gets this.
EVERY_PATH = "--ignore-submodules=none"

# The `git show` shape S5 passed (D-038). A merge is shown against git's own merge of its two parents (D-229): what the
# merger did by hand, a target-branch fix left out included, which a combined diff never prints. git cannot do that for
# three parents or more: those get the combined diff, and the unit says that it is not the whole story.
SHOW_FLAGS = (
    "--no-ext-diff", "--no-textconv", "--no-color", "--no-mailmap", "--no-show-signature", "--no-notes", "-M",
    "--format=fuller", "--stat", "--patch", EVERY_PATH,
)
REMERGE, COMBINED = "--diff-merges=remerge", "--diff-merges=dense-combined"
OCTOPUS_NOTE = b"diff: warning: Skipping remerge-diff for octopus merges."

# A section of the patch starts at one of these. Diff body lines start with ' ', '+', '-', '@' or '\\', git quotes
# any path with a control character in it, and --format=fuller indents the message, so a line that starts with one
# of these at column 0 can only be a section header.
SECTION_STARTS = (b"diff --git ", b"diff --cc ", b"diff --combined ")

# Why something was not read.
BINARY = "binary"
OVER_CHUNK = "section over the chunk limit"
HEADER_OVER_CHUNK = "header over the chunk limit"
OVER_UNIT = "unit over the size cap"
OCTOPUS = "merge of three or more branches: a file taken whole from one of them is not shown"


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
    """HOME and PATH, with the owner's git config replaced, no optional lock taken and no terminal prompt (D-038). LANG
    is always C.UTF-8: `_show` reads git's `error:` and `fatal:`, which a translated git writes in its own language.

    Nothing else passes: an inherited GIT_DIR, GIT_EXTERNAL_DIFF or GIT_CONFIG_* would redirect or reshape git.
    GIT_TERMINAL_PROMPT=0: a remote that answers 401 (GitHub does for a missing repo) fails at once instead of asking
    for a username on the owner's terminal (T-097).
    """
    source = os.environ if source is None else source
    for key in ("HOME", "PATH"):
        if not source.get(key):
            raise GitError(f"cannot run git without {key} in the environment")
    return {
        "HOME": source["HOME"], "PATH": source["PATH"], "LANG": "C.UTF-8",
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


def _show(repo, sha, tree, cap, merges=REMERGE):
    """git's bytes for one commit, at most cap + 1 of them: the reading stops there, whatever the commit's size.

    Showing a merge writes objects. They go into a directory of this call, so the audited repository is only read. git
    exits 0 when it cannot write them and prints no patch, so an `error:` line fails the call as an exit code does."""
    command = ["git", "-C", str(repo), "--no-pager", f"--attr-source={tree}", "show", *SHOW_FLAGS, merges,
               "--end-of-options", sha]
    objects = _git(repo, "rev-parse", "--path-format=absolute", "--git-path", "objects").rstrip("\n")
    quoted = objects.replace("\\", "\\\\").replace('"', '\\"')   # git's own quoting: a path may hold a colon
    with tempfile.TemporaryFile() as stderr, tempfile.TemporaryDirectory(prefix="fuguhiki-objects-") as own:
        # stderr is a file, not a pipe: a chatty stderr cannot stall the stdout read
        env = dict(git_env(), GIT_OBJECT_DIRECTORY=own, GIT_ALTERNATE_OBJECT_DIRECTORIES=f'"{quoted}"')
        process = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=stderr)
        with process.stdout:
            data = process.stdout.read(cap + 1)
        if len(data) > cap:
            process.kill()  # the git this call started, by its own handle
            process.wait()
            return data
        code = process.wait()
        stderr.seek(0)
        said = stderr.read().decode(errors="backslashreplace").strip().splitlines()
        if code != 0 or any(line.startswith(("error:", "fatal:")) for line in said):
            raise GitError(f"git show {sha} exited {code}: {(said or [''])[-1]}")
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


_ESCAPE = re.compile(rb"\\([0-7]{3}|.)", re.DOTALL)
_ESCAPED = {b"a": b"\a", b"b": b"\b", b"t": b"\t", b"n": b"\n", b"v": b"\v", b"f": b"\f", b"r": b"\r"}
_QUOTED_A = re.compile(r'"(?:[^"\\]|\\.)*" b/')


def unquote(path):
    """A path as git prints it to the path itself: git puts one with a quote, a backslash, a control character or a
    byte outside ASCII between double quotes, escaped as in C."""
    if len(path) < 2 or path[0] != '"' or path[-1] != '"':
        return path
    return unescape(path[1:-1])


def unescape(text):
    """Text with git's escapes for a path resolved, as an answer cites one: `src/\\303\\251.sh` is `src/` and an e with an acute."""
    def plain(match):
        code = match.group(1)
        return bytes([int(code, 8) & 255]) if len(code) == 3 else _ESCAPED.get(code, code)

    return _ESCAPE.sub(plain, text.encode("utf-8", "backslashreplace")).decode(errors="backslashreplace")


def header_path(line):
    """The path a section's first line names, the new side of a rename; None when `line` starts no section. The three
    forms are `diff --git a/P b/P`, `diff --cc P` and `diff --combined P`, each P quoted when it needs it (D-229)."""
    for start in ("diff --cc ", "diff --combined "):
        if line.startswith(start):
            return unquote(line[len(start):])
    if not line.startswith("diff --git "):
        return None
    sides = line[len("diff --git "):]
    if sides.endswith('"') and ' "b/' in sides:      # a quote inside a quoted path is escaped, so the last one is it
        return unquote(sides[sides.rindex(' "b/') + 1:])[2:]
    quoted = _QUOTED_A.match(sides)
    if quoted:
        return sides[quoted.end():]
    half = sides[2:2 + (len(sides) - 5) // 2]
    if sides == f"a/{half} b/{half}":                # the same name twice: the name itself may hold " b/"
        return half
    return sides.split(" b/", 1)[-1]                 # a rename; its "rename to" line is what `patch` goes by


def patch(text):
    """(kind, path, text) for each thing a patch says: "file" once per section, "old" for the name a rename or copy
    came from, "+" and "-" for each added and removed line. Header lines are read only before a section's first hunk
    and body lines only after it, so a changed line that looks like `+++ b/other` is a changed line (D-229)."""
    path, columns, named = None, 0, True
    for line in text.split("\n"):
        start = header_path(line)
        if start is not None:
            if not named:
                yield "file", path, ""
            path, columns, named = start, 0, False
        elif path is None:
            continue
        elif line.startswith("@@"):
            if not named:
                yield "file", path, ""
            named, columns = True, len(line) - len(line.lstrip("@")) - 1    # one column per parent
        elif columns:
            marks = line[:columns]
            if "+" in marks:
                yield "+", path, line[columns:]
            elif "-" in marks:
                yield "-", path, line[columns:]
        elif line.startswith(("rename to ", "copy to ")):
            path = unquote(line.split(" to ", 1)[1])
        elif line.startswith(("rename from ", "copy from ")):
            yield "old", unquote(line.split(" from ", 1)[1]), ""
    if not named:
        yield "file", path, ""


# What stands before an @ is a user name, not the host: https://github.com@evil.example/ goes to evil.example. A
# backslash ends the host as a slash does: https://evil.example\@github.com/ goes there too.
_URL_HOST = re.compile(r"https?://(?:[^\s/?#\\]*@)?([A-Za-z0-9.\-]+)", re.IGNORECASE)


def host_scan(section):
    """(URLs on added lines, sorted hosts on added lines that no removed line names) for one diff section's bytes."""
    hosts, urls = {"+": set(), "-": set()}, 0
    for kind, _, line in patch(section.decode("latin-1")):
        if kind in hosts:
            found = [h.lower() for h in _URL_HOST.findall(line)]
            urls += len(found) if kind == "+" else 0
            hosts[kind].update(found)
    return urls, tuple(sorted(hosts["+"] - hosts["-"]))


def _first_line(section):
    return section.split(b"\n", 1)[0].decode(errors="backslashreplace")


def _is_binary(section):
    return any(line.startswith(b"Binary files ") and line.endswith(b" differ") for line in section.split(b"\n"))


def _text(data):
    return data.decode(errors="backslashreplace")  # bytes that are not UTF-8 stay visible as \xNN (D-038)


def unit(repo, sha, chunk_bytes=CHUNK_BYTES, unit_bytes=UNIT_BYTES, tree=None):
    """One commit's material, chunked; what is not read is listed (principle 4)."""
    tree, partial = tree or empty_tree(repo), []
    data = _show(repo, sha, tree, unit_bytes)
    if data.rstrip(b"\n").endswith(b"\n" + OCTOPUS_NOTE):   # at column 0, where no commit message can put it
        data = _show(repo, sha, tree, unit_bytes, COMBINED)
        partial = [Unread(sha, OCTOPUS, 0)]
    if len(data) > unit_bytes:
        header, sections = split(data)
        # The header is kept for the report only when it ended before the cut; nothing of an oversize unit is reviewed.
        return Unit(sha, len(data), _text(header) if sections else "", [], [Unread(sha, OVER_UNIT, len(data))])

    header, sections = split(data)
    budget = chunk_bytes - len(header)
    if budget <= 0:
        return Unit(sha, len(data), _text(header), [], [Unread(sha, HEADER_OVER_CHUNK, len(header))])

    chunks, current, used, unread = [], [], 0, partial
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
