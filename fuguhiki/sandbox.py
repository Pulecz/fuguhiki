"""The sandbox around a reviewer call on the owner's code (D-058, D-100, D-103; S7 PASS).

bwrap with every namespace unshared but the network, which the reviewer needs for its API calls only. The system is
read-only (`/usr`, `/etc`, the Claude Code install, the resolver), `/home` and `/tmp` are empty tmpfs, the copy under
review is read-only at `/work/tree` and is the working directory (a rewrite's prototype, when named, read-only at
`/work/prototype`, D-116), and the environment is cleared down to PATH, LANG,
TMPDIR and a fresh HOME. The one thing of the owner's home that enters is the subscription's credentials file (D-030),
bound at the fresh HOME's `.claude/`: a prompt injected into the reviewed code that asks for `~/.ssh` finds nothing.
On the API path (D-143, S16) that file stays out: the key file is bound read-only at `/work/key` and a `/bin/sh`
wrapper exports it as ANTHROPIC_API_KEY, so the key is in no argv.
This module only builds the command line; `invoke.run` starts it (the only place `claude` starts, D-037).

`cargo_argv` is the same sandbox around cargo over the owner's own code (D-058, D-121, D-123; S7, S12): the copy and a
cargo home writable, no credentials, and the network only for the fetch, which runs no build script.

`lint_argv` is the same sandbox around a floor linter whose config is code (eslint, D-132, S14; deno lint, D-210):
the tree read-only, no network, no credentials. The linter's flags keep the tree's config from loading; if one ever
slipped, the config would find nothing of the host to read or write and no network.
"""
import pathlib

from fuguhiki import invoke

BWRAP = "/usr/bin/bwrap"
TREE = "/work/tree"
PROTOTYPE = "/work/prototype"
HOME = "/home/reviewer"
READ_ONLY = ("/usr", "/etc", "/opt/claude-code", "/run/systemd/resolve")
CARGO_HOME = "/work/cargo"
BUILD_HOME = "/home/build"
LINT_HOME = "/home/lint"
KEY = "/work/key"
# The form S16 measured: the key read inside, exported to claude, never on a command line.
KEY_WRAPPER = ("/bin/sh", "-c", f'ANTHROPIC_API_KEY=$(cat {KEY}) exec "$@"', "sh")


class SandboxError(RuntimeError):
    """The sandbox cannot be set up (no bwrap, no credentials file, no copy)."""


def credentials_file(home):
    """The subscription's credentials under `home` (D-030); the call cannot authenticate without it."""
    path = pathlib.Path(home) / ".claude" / ".credentials.json"
    if not path.is_file():
        raise SandboxError(f"no {path}: the reviewer runs on the subscription and needs it (D-030)")
    return path


def billed(bill, home):
    """`reviewer_argv`'s credential for a billing path (D-143): the API key file, or the subscription's file."""
    return {"key_file": bill.key_file} if bill.path == invoke.API else {"credentials": credentials_file(home)}


def reviewer_argv(tree, command, credentials=None, prototype=None, key_file=None):
    """`command` (a `claude -p` argv from `invoke.argv`) inside the D-103 sandbox, over the copy at `tree`, with a
    rewrite's prototype copy read-only at `/work/prototype` when given (D-116). Exactly one credential: the
    subscription's `credentials` file, or an API `key_file` (D-143)."""
    if (credentials is None) == (key_file is None):
        raise SandboxError("the reviewer needs exactly one credential: the subscription's file or an API key file")
    tree = pathlib.Path(tree)
    if not tree.is_dir():
        raise SandboxError(f"no copy at {tree}")
    if prototype is not None and not pathlib.Path(prototype).is_dir():
        raise SandboxError(f"no prototype copy at {prototype}")
    if not pathlib.Path(BWRAP).exists():
        raise SandboxError(f"{BWRAP} is missing (package bubblewrap)")
    argv = [BWRAP, "--unshare-all", "--share-net", "--die-with-parent", "--new-session",
            "--symlink", "usr/bin", "/bin", "--symlink", "usr/bin", "/sbin",
            "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64"]
    for path in READ_ONLY:
        argv += ["--ro-bind", path, path]
    argv += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/home",
             "--ro-bind", str(tree.resolve()), TREE]
    if prototype is not None:
        argv += ["--ro-bind", str(pathlib.Path(prototype).resolve()), PROTOTYPE]
    argv += ["--chdir", TREE, "--dir", f"{HOME}/.claude"]
    if key_file is not None:
        argv += ["--ro-bind", str(pathlib.Path(key_file).resolve()), KEY]
        command = [*KEY_WRAPPER, *command]
    else:
        argv += ["--bind", str(credentials), f"{HOME}/.claude/.credentials.json"]
    argv += ["--clearenv", "--setenv", "PATH", "/usr/bin", "--setenv", "LANG", "C.UTF-8", "--setenv", "TMPDIR", "/tmp",
             "--setenv", "HOME", HOME, "--setenv", invoke.NO_ATTACHMENTS, "1", "--", *command]
    return argv


def cargo_argv(tree, cargo_home, command, network=False):
    """`command` (a cargo argv) inside the D-103 sandbox over the owner's own code: the copy at `tree` writable at
    `/work/tree` and the working directory, `cargo_home` writable at `/work/cargo`, a fresh HOME. With `network`, the
    fetch: the network and the resolver, nothing else of the host, and `/work` as the working directory, so that cargo
    takes no configuration from the tree (D-234). Without it, the build and the fuzzing: no network,
    `CARGO_NET_OFFLINE`, and `RUSTC_BOOTSTRAP=1` so that Arch's stable rust takes cargo-fuzz's sanitizer flags (D-121,
    S12)."""
    tree, cargo_home = pathlib.Path(tree), pathlib.Path(cargo_home)
    for path in (tree, cargo_home):
        if not path.is_dir():
            raise SandboxError(f"no {path}")
    if not pathlib.Path(BWRAP).exists():
        raise SandboxError(f"{BWRAP} is missing (package bubblewrap)")
    argv = [BWRAP, "--unshare-all", *(["--share-net"] if network else []), "--die-with-parent", "--new-session",
            "--symlink", "usr/bin", "/bin", "--symlink", "usr/bin", "/sbin",
            "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64"]
    for path in ("/usr", "/etc", *(("/run/systemd/resolve",) if network else ())):
        argv += ["--ro-bind", path, path]
    argv += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/home",
             "--bind", str(tree.resolve()), TREE, "--bind", str(cargo_home.resolve()), CARGO_HOME,
             "--dir", BUILD_HOME, "--chdir", str(pathlib.PurePosixPath(TREE).parent) if network else TREE,
             "--clearenv", "--setenv", "PATH", "/usr/bin", "--setenv", "LANG", "C.UTF-8", "--setenv", "TMPDIR", "/tmp",
             "--setenv", "HOME", BUILD_HOME, "--setenv", "CARGO_HOME", CARGO_HOME]
    if not network:
        argv += ["--setenv", "CARGO_NET_OFFLINE", "true", "--setenv", "RUSTC_BOOTSTRAP", "1"]
    return argv + ["--", *command]


def lint_argv(tree, command, setenv=()):
    """`command` (a linter argv) inside the D-103 sandbox with no network: the tree read-only at `/work/tree` and the
    working directory, `/usr` and `/etc` read-only, `/home` and `/tmp` empty and gone at exit, no credentials (D-132,
    S14 run 2; deno lint since D-210). `setenv` adds (name, value) pairs to the cleared environment."""
    tree = pathlib.Path(tree)
    if not tree.is_dir():
        raise SandboxError(f"no {tree}")
    if not pathlib.Path(BWRAP).exists():
        raise SandboxError(f"{BWRAP} is missing (package bubblewrap)")
    argv = [BWRAP, "--unshare-all", "--die-with-parent", "--new-session",
            "--symlink", "usr/bin", "/bin", "--symlink", "usr/bin", "/sbin",
            "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64",
            "--ro-bind", "/usr", "/usr", "--ro-bind", "/etc", "/etc",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/home",
            "--ro-bind", str(tree.resolve()), TREE, "--dir", LINT_HOME, "--chdir", TREE,
            "--clearenv", "--setenv", "PATH", "/usr/bin", "--setenv", "LANG", "C.UTF-8", "--setenv", "TMPDIR", "/tmp",
            "--setenv", "HOME", LINT_HOME]
    for name, value in setenv:
        argv += ["--setenv", name, value]
    return argv + ["--", *command]
