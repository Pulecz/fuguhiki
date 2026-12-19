"""Run a command with TMPDIR set to a private dir and fail when it leaves anything there (standard rule 35).

Usage: python tools/no_leftovers.py -- CMD ...

The private dir is made in the current temp dir, prefix `fuguhiki-suite-`. Every temp dir fuguhiki makes
(`fuguhiki-fuzz-`, `-review-`, `-floor-`, `-fast-`, ...) comes from `tempfile`, which reads TMPDIR, so whatever
CMD leaves behind lands in that dir. Not covered: the package reader's dirs under XDG_RUNTIME_DIR.

After CMD exits, an empty dir is removed and CMD's exit code is returned. A dir that is not empty is kept for a
look: each entry is printed with its size in bytes (`du -x -s -B1`), and the exit code is 1 when CMD itself
passed, CMD's own code when it failed. A wrong command line exits 2.
"""
import os
import subprocess
import sys
import tempfile

LEFTOVER = 1
USAGE = 2
PREFIX = "fuguhiki-suite-"


def du(path):
    out = subprocess.run(["du", "-x", "-s", "-B1", path], capture_output=True, text=True, check=True).stdout
    return int(out.split()[0])


def main(argv):
    if len(argv) < 2 or argv[0] != "--":
        print("usage: python tools/no_leftovers.py -- CMD ...", file=sys.stderr)
        return USAGE
    private = tempfile.mkdtemp(prefix=PREFIX)
    code = subprocess.run(argv[1:], env=dict(os.environ, TMPDIR=private)).returncode
    left = sorted(os.listdir(private))
    if not left:
        os.rmdir(private)
        return code
    print(f"no_leftovers: {len(left)} entries left in {private}, {du(private)} bytes in all; kept for a look:",
          file=sys.stderr)
    for name in left:
        print(f"  {name}: {du(os.path.join(private, name))} bytes", file=sys.stderr)
    return code or LEFTOVER


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
