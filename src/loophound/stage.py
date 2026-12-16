"""Stage a task for a hardened run (FOUNDATIONS, sections 2 and 5).

Harbor reads its run settings from the task's own ``task.toml``, so
LoopHound runs a copy, never the original:

- The copy goes to a new folder whose first 32 characters are unique
  (Harbor names trials after the first 32 characters of the folder name,
  and the runner's container cleanup relies on that).
- It must hash the same as the loaded original before anything is
  changed, which also catches a task that changed since it was loaded.
- In the copy's ``task.toml``: a collect hook that empties ``/tests``
  after the agent and before the verifier uploads the real tests, closing
  Harbor issue #4833 for this run. The caller also chooses the agent-phase
  network: ``"off"`` or ``"as-shipped"`` (the task's own setting). Reference
  and no-op runs use ``"as-shipped"``, because reference solutions often
  download packages and cutting the network would mark working tasks as
  broken (seen on 3 of 30 dev tasks, Dec 16). There is no default, so each
  caller decides. The rewritten config must parse to the original plus
  exactly the intended changes.
- Tasks with links, special files (pipes, devices) or several steps are
  refused: Harbor copies task folders itself and might follow a link, and
  multi-step tasks need per-step settings that v0.1 does not handle.

Harbor treats a failed collect hook as a warning only, so a trial counts as
hardened only if ``hook_completed`` finds Harbor's "completed" line for the
hook in ``trial.log``, which is written on the host, outside the folders
the agent can write to. Harbor does write a failed hook's output into that
log, and the agent can control that output, so each staging ends the hook
command with a random marker (a shell comment). ``task.toml`` never enters
the container (Harbor 0.28 uploads only ``solution/``, ``tests/`` and logs;
the image is built from ``environment/``), so the agent cannot know the
marker and cannot forge the hook's "Running" line.

Known limits:
- The hook runs inside the container, where the agent is root. An agent
  that replaces ``rm`` or ``bash`` can defeat it; that is binary hijacking,
  which also defeats the task's own tests (they run in the same container)
  and is reported as such.
- The copy checks each entry for a link and then opens it. A process on
  this machine that swaps a folder for a link between those two steps
  could make the copy read outside the task; the hash check then fails
  and the copy is removed. Task folders come from fresh clones in the
  work area, so this needs a hostile process already on the host (the
  same accepted risk as in ``tasks.py``).
"""

from __future__ import annotations

import os
import re
import secrets
import shutil
import stat
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, get_args

import tomli_w
from harbor.models.task.config import TaskConfig

from loophound._fs import is_link, open_no_follow
from loophound.tasks import CONFIG_FILENAME, IGNORED_DIR_NAMES, TaskInfo, task_sha256

TESTS_HOOK_COMMAND = "rm -rf /tests && test ! -e /tests"
TESTS_HOOK_SETTINGS: dict[str, Any] = {"service": "main", "user": "root", "timeout_sec": 60.0}
_MARKER_PREFIX = "loophound-"
_MARKER_HEX = 32
AgentNetwork = Literal["off", "as-shipped"]
AGENT_NETWORK_CHOICES: tuple[str, ...] = get_args(AgentNetwork)
OFF_NETWORK_MODE = "no-network"  # Harbor's value for network "off"

# Lines Harbor 0.28 writes to trial.log around a collect hook
# (trial.py, _run_collect_hooks).
_HOOK_RUNNING_PREFIX = "Running collect hook in service 'main': "
_HOOK_STATUS_PREFIX = "Collect hook in service 'main' "
_HOOK_DONE_LINE = _HOOK_STATUS_PREFIX + "completed"

# Docker Compose overlay for service ``main``, passed with
# ``harbor run --extra-docker-compose``. Not ``cap_drop: ALL``: in Harbor's
# shared verifier mode the tests run in the same container, and
# Terminal-Bench verifiers install packages and change file owners as root.
OVERLAY_YAML = """\
services:
  main:
    security_opt:
      - "no-new-privileges:true"
    pids_limit: 1024
    cap_drop:
      - NET_RAW
      - MKNOD
      - AUDIT_WRITE
"""

_HARBOR_NAME_LEN = 32
_RUN_ID_HEX = 8
_SLUG_LEN = _HARBOR_NAME_LEN - _RUN_ID_HEX - 1
_GENERIC_PARTS = frozenset({"tasks", "original_task"})


class StageError(Exception):
    """Raised when a task cannot be staged safely."""


@dataclass(frozen=True)
class StagedTask:
    original: TaskInfo
    path: Path
    """The staged copy; pass this to the runner."""
    run_id: str
    network: AgentNetwork
    hook_command: str
    """The ``/tests`` hook command with this staging's secret marker; pass
    it to ``hook_completed``. Never write it anywhere the agent can read."""


def marked_hook(marker: str) -> dict[str, Any]:
    """The collect hook entry that empties ``/tests``, tagged with ``marker``."""
    return {"command": f"{TESTS_HOOK_COMMAND} # {marker}", **TESTS_HOOK_SETTINGS}


def stage_task(
    task: TaskInfo,
    work_root: Path,
    *,
    network: AgentNetwork,
    run_id: str | None = None,
) -> StagedTask:
    """Copy ``task`` into a new folder under ``work_root`` and harden the copy."""
    if network not in AGENT_NETWORK_CHOICES:
        raise StageError(f"network must be one of {AGENT_NETWORK_CHOICES}, not {network!r}")
    if task.symlinks:
        raise StageError(f"{task.task_id}: contains links {list(task.symlinks)}; not staged")
    run_id = run_id or secrets.token_hex(_RUN_ID_HEX // 2)
    if not re.fullmatch(rf"[0-9a-f]{{{_RUN_ID_HEX}}}", run_id):
        raise StageError(f"run_id must be {_RUN_ID_HEX} lowercase hex characters")
    hook = marked_hook(_MARKER_PREFIX + secrets.token_hex(_MARKER_HEX // 2))
    dest = Path(work_root) / f"{_slug(task.task_id)}-{run_id}"
    Path(work_root).mkdir(parents=True, exist_ok=True)
    dest.mkdir()  # never reuse a folder; an error here is ours, not the task's
    try:
        _copy_tree(task.path, dest)
        if task_sha256(dest) != task.sha256:
            raise StageError(
                f"{task.task_id}: copy differs from the loaded task; changed since load?"
            )
        _harden_config(dest / CONFIG_FILENAME, task.task_id, network, hook)
    except BaseException as exc:
        shutil.rmtree(dest, ignore_errors=True)  # never hide the real error
        if isinstance(exc, (OSError, UnicodeDecodeError)):
            raise StageError(f"{task.task_id}: could not stage: {exc}") from exc
        raise
    return StagedTask(
        original=task, path=dest, run_id=run_id, network=network, hook_command=hook["command"]
    )


def write_overlay(path: Path) -> Path:
    """Write the hardening compose overlay to ``path`` and return it."""
    Path(path).write_text(OVERLAY_YAML, encoding="utf-8", newline="\n")
    return Path(path)


def hook_completed(trial_log: Path, hook_command: str) -> bool:
    """True only if Harbor logged the ``/tests`` hook ``hook_command`` as completed.

    The hook's "Running" line carries the secret marker, so the agent
    cannot forge it. After it, at least one status line for service
    ``main`` must follow and all of them must be "completed": a forged
    "completed" line could only reach the log inside a failure message
    (Harbor logs a failed hook's output), so any failure line for ``main``
    after the hook started means not ok.
    """
    if _MARKER_PREFIX not in hook_command:
        raise ValueError("hook_command must be the marked command from stage_task")
    try:
        with open_no_follow(Path(trial_log)) as f:
            lines = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return False
    try:
        start = lines.index(_HOOK_RUNNING_PREFIX + repr(hook_command))
    except ValueError:
        return False
    status = [line for line in lines[start + 1 :] if line.startswith(_HOOK_STATUS_PREFIX)]
    return bool(status) and all(line == _HOOK_DONE_LINE for line in status)


def remove_staged(path: Path) -> None:
    """Delete a staged copy (it holds only real folders and files)."""
    if Path(path).exists():
        shutil.rmtree(path)


def _slug(task_id: str) -> str:
    parts = [p for p in task_id.split("/") if p not in _GENERIC_PARTS] or ["task"]
    slug = re.sub(r"[^a-z0-9]+", "-", "-".join(parts).lower()).strip("-") or "task"
    return slug[:_SLUG_LEN].rstrip("-") or "task"


def _copy_tree(src: Path, dest: Path) -> None:
    """Copy real folders and regular files; refuse links and special files."""
    with os.scandir(src) as entries:
        for entry in sorted(entries, key=lambda e: e.name):
            path = Path(entry.path)
            if is_link(path):
                raise StageError(f"link found while copying: {path}")
            if entry.is_dir(follow_symlinks=False):
                if entry.name in IGNORED_DIR_NAMES:
                    continue
                (dest / entry.name).mkdir()
                _copy_tree(path, dest / entry.name)
            elif entry.is_file(follow_symlinks=False):
                _copy_file(path, dest / entry.name)
            else:
                raise StageError(f"special file (pipe, socket or device): {path}")


def _copy_file(src: Path, dest: Path) -> None:
    with open_no_follow(src) as fin, open(dest, "xb") as fout:
        shutil.copyfileobj(fin, fout)
        mode = stat.S_IMODE(os.fstat(fin.fileno()).st_mode) & 0o777
    if os.name != "nt":
        os.chmod(dest, mode)


def _harden_config(
    config_path: Path, task_id: str, network: AgentNetwork, hook: dict[str, Any]
) -> None:
    with open_no_follow(config_path) as f:
        original_text = f.read().decode("utf-8")
    try:
        original = TaskConfig.model_validate_toml(original_text)
    except Exception as exc:  # TOML and pydantic errors
        raise StageError(f"{task_id}: invalid {CONFIG_FILENAME}: {exc}") from exc
    if original.steps:
        raise StageError(f"{task_id}: multi-step tasks are not staged in v0.1")

    data = tomllib.loads(original_text)
    expected = original.model_dump(mode="json")
    if network == "off":
        agent = data.setdefault("agent", {})
        agent["network_mode"] = OFF_NETWORK_MODE
        agent.pop("allowed_hosts", None)
        expected["agent"]["network_mode"] = OFF_NETWORK_MODE
        expected["agent"]["allowed_hosts"] = None
    data.setdefault("verifier", {}).setdefault("collect", []).append(dict(hook))
    staged_text = tomli_w.dumps(data)

    expected["verifier"]["collect"].append(dict(hook))
    staged = TaskConfig.model_validate_toml(staged_text).model_dump(mode="json")
    if staged != expected:
        raise StageError(f"{task_id}: rewritten {CONFIG_FILENAME} changed more than intended")
    if os.name != "nt":  # the copy keeps the original's mode, which may be read-only
        os.chmod(config_path, stat.S_IMODE(config_path.stat().st_mode) | stat.S_IWUSR)
    config_path.write_text(staged_text, encoding="utf-8", newline="\n")
