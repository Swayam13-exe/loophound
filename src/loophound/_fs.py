"""Small file-system helpers shared by the loader and the runner."""

from __future__ import annotations

import io
import os
import stat
from pathlib import Path

# O_NOFOLLOW makes open() fail on a symlink instead of following it, and
# O_NONBLOCK makes opening a named pipe return at once instead of waiting
# for a writer. Windows has neither; creating symlinks there needs extra
# privileges, and junctions only point at folders, which open() refuses.
_OPEN_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_BINARY", 0)
)


def is_link(path: Path) -> bool:
    """A symlink, or a Windows junction (which ``is_symlink`` misses)."""
    return path.is_symlink() or path.is_junction()


def open_no_follow(path: Path) -> io.BufferedReader:
    """Open a regular file for binary reading.

    Refuses a symlink where the OS can, and anything that is not a regular
    file (a pipe or device swapped in after an earlier check), with
    ``OSError``.
    """
    fd = os.open(path, _OPEN_FLAGS)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"not a regular file: {path}")
        return io.BufferedReader(io.FileIO(fd, "rb"))
    except BaseException:
        os.close(fd)
        raise
