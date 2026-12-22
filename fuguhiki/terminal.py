"""Text for the terminal (D-230). File names, package names and tool messages are written by whoever wrote the audited
code, and a name may hold an escape sequence or a line break: printed as it is, it could erase a BLOCKS line above it or
write a `fast: pass` of its own, and one that is not UTF-8 would end the run."""
import sys


def shown(text):
    """`text` with every character that does not print written as its escape: control characters, line breaks, the marks
    that turn the writing direction, bytes that are not UTF-8."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in str(text))


def say(*lines, file=None, end="\n", flush=False):
    """Print each of `lines` as one line of the terminal, no more, whatever is in it."""
    for line in lines:
        print(shown(line), file=file or sys.stdout, end=end, flush=flush)
