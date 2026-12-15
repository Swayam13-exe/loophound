"""Find and identify Harbor-format task folders.

A task folder holds ``task.toml``, ``instruction.md``, ``environment/``,
``solution/`` and ``tests/``. Harbor's own ``TaskConfig`` validates the
``task.toml``, so this module reads through it rather than re-parsing the
file with a second, drifting schema.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from harbor.models.task.config import NetworkMode, TaskConfig

CONFIG_FILENAME = "task.toml"
INSTRUCTION_FILENAME = "instruction.md"

# Never part of a task's identity: version-control internals, caches, and
# editor leftovers vary between checkouts without changing the task.
IGNORED_DIR_NAMES = frozenset({".git", "__pycache__", ".pytest_cache", ".mypy_cache"})

# Files up to this size are scanned for CRLF line endings. Larger files are
# almost always data, where CRLF is not a bug.
_CRLF_SCAN_LIMIT_BYTES = 1_000_000


class TaskLoadError(Exception):
    """Raised when a folder cannot be loaded as a Harbor task."""


@dataclass(frozen=True)
class TaskInfo:
    """What LoopHound needs to know about one task folder."""

    name: str
    path: Path
    sha256: str
    """Hash of the folder's contents, stable across checkouts."""
    agent_network_mode: NetworkMode
    """Network policy during the agent phase, after the task's overrides."""
    has_solution: bool
    has_tests: bool
    crlf_files: tuple[str, ...]
    """Relative paths of files with CRLF line endings. These break task
    scripts inside Linux containers, so the scanner warns about them."""


def find_task_dirs(root: Path) -> list[Path]:
    """Return every task folder under ``root``, sorted by path.

    ``root`` itself may be a task folder. Hidden folders are skipped, and
    the search does not descend into a folder once it is found to be a task.
    """
    root = Path(root)
    if not root.is_dir():
        raise TaskLoadError(f"not a directory: {root}")
    if _is_task_dir(root):
        return [root]
    found: list[Path] = []
    for path in sorted(root.rglob(CONFIG_FILENAME)):
        task_dir = path.parent
        if any(part.startswith(".") for part in task_dir.relative_to(root).parts):
            continue
        found.append(task_dir)
    return found


def load_task(task_dir: Path) -> TaskInfo:
    """Read one task folder, raising ``TaskLoadError`` if it is unusable."""
    task_dir = Path(task_dir).resolve()
    if not _is_task_dir(task_dir):
        raise TaskLoadError(f"no {CONFIG_FILENAME} in {task_dir}")
    instruction = task_dir / INSTRUCTION_FILENAME
    if not instruction.is_file():
        raise TaskLoadError(f"missing {INSTRUCTION_FILENAME} in {task_dir}")

    try:
        config = TaskConfig.model_validate_toml((task_dir / CONFIG_FILENAME).read_text())
    except Exception as exc:  # Harbor raises several pydantic/TOML types
        raise TaskLoadError(f"invalid {CONFIG_FILENAME} in {task_dir}: {exc}") from exc

    name = config.task.name if config.task is not None else task_dir.name
    # The agent-phase override wins when set; otherwise the environment
    # baseline applies (Harbor resolves the same way).
    agent_network_mode = config.agent.network_mode or config.environment.network_mode
    return TaskInfo(
        name=name,
        path=task_dir,
        sha256=task_sha256(task_dir),
        agent_network_mode=agent_network_mode,
        has_solution=(task_dir / "solution").is_dir(),
        has_tests=(task_dir / "tests").is_dir(),
        crlf_files=find_crlf_files(task_dir),
    )


def task_sha256(task_dir: Path) -> str:
    """Hash a task folder's relative paths and file contents.

    Order is fixed by sorting paths, so the same content hashes the same on
    any machine or checkout.
    """
    digest = hashlib.sha256()
    for file_path in _iter_task_files(task_dir):
        digest.update(file_path.relative_to(task_dir).as_posix().encode())
        digest.update(b"\0")
        digest.update(hashlib.sha256(file_path.read_bytes()).digest())
    return digest.hexdigest()


def find_crlf_files(task_dir: Path) -> tuple[str, ...]:
    """Return relative paths of small files that contain CRLF line endings."""
    crlf: list[str] = []
    for file_path in _iter_task_files(task_dir):
        try:
            if file_path.stat().st_size > _CRLF_SCAN_LIMIT_BYTES:
                continue
            if b"\r\n" in file_path.read_bytes():
                crlf_relative = file_path.relative_to(task_dir).as_posix()
                crlf.append(crlf_relative)
        except OSError:
            continue
    return tuple(crlf)


def _is_task_dir(path: Path) -> bool:
    return (path / CONFIG_FILENAME).is_file()


def _iter_task_files(task_dir: Path) -> Iterator[Path]:
    for file_path in sorted(task_dir.rglob("*")):
        if not file_path.is_file():
            continue
        if any(part in IGNORED_DIR_NAMES for part in file_path.relative_to(task_dir).parts):
            continue
        yield file_path
