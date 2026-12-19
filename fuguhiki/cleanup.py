"""Removing a scratch directory this process made (T-117, D-211).

`shutil.rmtree(path, ignore_errors=True)` left 471M of Go's module cache in the floor's scratch dir: Go makes its
module directories read-only (0555), so rmtree could not unlink their entries and said nothing (journal 0147).
`remove_tree` makes every real directory under the path writable first, never following a symlink, then removes the
tree and raises on any failure, so a leftover is an error on the terminal rather than a full temp dir weeks later.
"""
import os
import pathlib
import shutil
import stat


def remove_tree(path):
    """Remove `path` and everything under it, read-only directories and files included. A path already gone is
    fine; anything else that cannot be removed raises OSError. A symlink is removed as a link: its target, inside the
    tree or outside it, is never changed."""
    path = pathlib.Path(path)
    if not os.path.lexists(path):
        return
    if path.is_symlink() or not path.is_dir():
        path.unlink()
        return
    _writable(path)
    for root, dirs, _files in os.walk(path, topdown=True, followlinks=False):
        for name in dirs:
            child = os.path.join(root, name)
            if not os.path.islink(child):
                _writable(child)   # before os.walk descends into it: a 0000 directory cannot be listed
    shutil.rmtree(path)


def _writable(directory):
    mode = os.lstat(directory).st_mode
    if stat.S_IMODE(mode) & stat.S_IRWXU != stat.S_IRWXU:
        os.chmod(directory, stat.S_IMODE(mode) | stat.S_IRWXU)   # never a link: the callers check it first
