from pathlib import Path

import pytest
from harbor.models.task.config import NetworkMode

from loophound.tasks import (
    TaskLoadError,
    find_crlf_files,
    find_task_dirs,
    load_task,
    task_sha256,
)

MINIMAL_CONFIG = """
[task]
name = "test-org/example-task"
"""


def make_task(root: Path, *, name: str = "task-a", config: str = MINIMAL_CONFIG) -> Path:
    """Build a minimal task folder with LF line endings on every OS.

    ``newline="\\n"`` matters: plain ``write_text`` converts to CRLF on
    Windows, which is the bug the CRLF check exists to catch.
    """
    task_dir = root / name
    (task_dir / "environment").mkdir(parents=True)
    (task_dir / "solution").mkdir()
    (task_dir / "tests").mkdir()
    (task_dir / "task.toml").write_text(config, newline="\n")
    (task_dir / "instruction.md").write_text("Do the thing.\n", newline="\n")
    (task_dir / "environment" / "Dockerfile").write_text("FROM debian:stable-slim\n", newline="\n")
    (task_dir / "solution" / "solve.sh").write_text("#!/bin/sh\nexit 0\n", newline="\n")
    (task_dir / "tests" / "test.sh").write_text("#!/bin/sh\nexit 0\n", newline="\n")
    return task_dir


def test_find_task_dirs_finds_nested_tasks(tmp_path: Path) -> None:
    make_task(tmp_path, name="a")
    make_task(tmp_path, name="nested/b")
    assert find_task_dirs(tmp_path) == [tmp_path / "a", tmp_path / "nested" / "b"]


def test_find_task_dirs_accepts_a_single_task_dir(tmp_path: Path) -> None:
    task_dir = make_task(tmp_path)
    assert find_task_dirs(task_dir) == [task_dir]


def test_find_task_dirs_skips_hidden_dirs(tmp_path: Path) -> None:
    make_task(tmp_path / ".cache", name="hidden")
    make_task(tmp_path, name="visible")
    assert find_task_dirs(tmp_path) == [tmp_path / "visible"]


def test_find_task_dirs_rejects_a_missing_root(tmp_path: Path) -> None:
    with pytest.raises(TaskLoadError):
        find_task_dirs(tmp_path / "missing")


def test_load_task_reads_the_config(tmp_path: Path) -> None:
    info = load_task(make_task(tmp_path))
    assert info.name == "test-org/example-task"
    assert info.has_solution
    assert info.has_tests
    assert info.agent_network_mode is NetworkMode.PUBLIC
    assert info.crlf_files == ()


def test_load_task_uses_agent_network_override(tmp_path: Path) -> None:
    config = MINIMAL_CONFIG + '\n[agent]\nnetwork_mode = "no-network"\n'
    info = load_task(make_task(tmp_path, config=config))
    assert info.agent_network_mode is NetworkMode.NO_NETWORK


def test_load_task_falls_back_to_environment_network_mode(tmp_path: Path) -> None:
    config = MINIMAL_CONFIG + '\n[environment]\nnetwork_mode = "no-network"\n'
    info = load_task(make_task(tmp_path, config=config))
    assert info.agent_network_mode is NetworkMode.NO_NETWORK


def test_load_task_requires_instruction(tmp_path: Path) -> None:
    task_dir = make_task(tmp_path)
    (task_dir / "instruction.md").unlink()
    with pytest.raises(TaskLoadError, match=r"instruction\.md"):
        load_task(task_dir)


def test_load_task_reports_invalid_toml(tmp_path: Path) -> None:
    task_dir = make_task(tmp_path)
    (task_dir / "task.toml").write_text("this is not toml [[[")
    with pytest.raises(TaskLoadError, match=r"invalid task\.toml"):
        load_task(task_dir)


def test_task_sha256_ignores_caches_and_is_order_stable(tmp_path: Path) -> None:
    first = make_task(tmp_path, name="first")
    second = make_task(tmp_path, name="second")
    (second / "__pycache__").mkdir()
    (second / "__pycache__" / "junk.pyc").write_bytes(b"cache")
    assert task_sha256(first) == task_sha256(second)


def test_task_sha256_changes_with_content(tmp_path: Path) -> None:
    task_dir = make_task(tmp_path)
    before = task_sha256(task_dir)
    (task_dir / "tests" / "test.sh").write_text("#!/bin/sh\nexit 1\n")
    assert task_sha256(task_dir) != before


def test_find_crlf_files_flags_windows_line_endings(tmp_path: Path) -> None:
    task_dir = make_task(tmp_path)
    (task_dir / "tests" / "test.sh").write_bytes(b"#!/bin/sh\r\nexit 0\r\n")
    assert find_crlf_files(task_dir) == ("tests/test.sh",)


def test_load_task_rejects_a_folder_without_config(tmp_path: Path) -> None:
    with pytest.raises(TaskLoadError):
        load_task(tmp_path)


def test_task_sha256_changes_when_a_file_is_renamed(tmp_path: Path) -> None:
    """Same bytes under a different path is a different task."""
    task_dir = make_task(tmp_path)
    before = task_sha256(task_dir)
    (task_dir / "tests" / "test.sh").rename(task_dir / "tests" / "check.sh")
    assert task_sha256(task_dir) != before
