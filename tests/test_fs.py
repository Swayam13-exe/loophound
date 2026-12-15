import os
import sys
from pathlib import Path

import pytest
from conftest import LinkMaker

from loophound._fs import is_link, open_no_follow


def test_open_no_follow_reads_a_regular_file(tmp_path: Path) -> None:
    path = tmp_path / "f"
    path.write_bytes(b"data")
    with open_no_follow(path) as f:
        assert f.read() == b"data"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no O_NOFOLLOW")
def test_open_no_follow_refuses_a_symlink(tmp_path: Path, file_link: LinkMaker) -> None:
    target = tmp_path / "target"
    target.write_bytes(b"secret")
    file_link(tmp_path / "link", target)
    with pytest.raises(OSError):
        open_no_follow(tmp_path / "link")


def test_is_link_sees_folder_links_and_junctions(tmp_path: Path, dir_link: LinkMaker) -> None:
    target = tmp_path / "target"
    target.mkdir()
    dir_link(tmp_path / "link", target)
    assert is_link(tmp_path / "link")
    assert not is_link(target)


@pytest.mark.skipif(sys.platform == "win32", reason="named pipes via mkfifo are POSIX-only")
def test_open_no_follow_refuses_a_pipe_without_hanging(tmp_path: Path) -> None:
    fifo = tmp_path / "pipe"
    if sys.platform != "win32":  # skipif guards the run; this guards mypy on Windows
        os.mkfifo(fifo)
        with pytest.raises(OSError, match="not a regular file"):
            open_no_follow(fifo)
