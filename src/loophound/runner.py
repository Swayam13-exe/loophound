"""Run one Harbor trial in a fresh container and read back its reward.

Harbor owns the container lifecycle (build, run, verify, clean up). This
module shells out to its CLI and reads the per-trial ``result.json``, so
the sandbox details stay in one upstream project.

Harbor behaviours that shape this module:

- An existing job folder is treated as a resume, and trials that already
  finished are skipped. Every run therefore needs a job name never used
  under ``jobs_dir``; reusing one is refused.
- The trial folder also holds files copied out of the container (agent and
  verifier logs). Only ``<job>/<trial>/result.json``, which Harbor writes
  itself, is read as the result. A ``result.json`` anywhere deeper could
  have been planted by the agent under test.
- Containers belong to the Docker daemon, not to the Harbor process.
  Killing Harbor leaves its compose project running, so after a timeout,
  an interrupt or a failed exit the project is taken down explicitly.

Limit: one runner per task folder *name* at a time (the first 32
characters, as Harbor truncates them). If a trial ends badly before Harbor
has created its trial folder, cleanup finds its containers by that name.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

from loophound._fs import is_link, open_no_follow

RESULT_FILENAME = "result.json"
HARBOR_BIN_ENV = "LOOPHOUND_HARBOR_BIN"
LOGS_DIRNAME = "_logs"
_KILL_WAIT_SEC = 30.0
_DOCKER_CMD_TIMEOUT_SEC = 120.0
# Starts with a letter or digit, never ends with "." (Windows strips it).
_JOB_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9_-])?$")
_WINDOWS_RESERVED = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{i}" for i in range(1, 10)}
    | {f"lpt{i}" for i in range(1, 10)}
)
# Harbor: f"{task_name[:32].rstrip('_-')}__{random 7 chars}". After
# sanitising, a trial's project name is "<prefix><7 chars>__<role>...".
_TRIAL_TASK_NAME_LEN = 32
_TRIAL_PROJECT_RE = re.compile(r"^[a-z0-9]{7}__")


class RunnerError(Exception):
    """Raised when a trial cannot be started or its outputs cannot be written."""


@dataclass(frozen=True)
class TrialOutcome:
    """What one trial produced."""

    reward: float | None
    """Verifier reward, or None when verification did not produce one."""
    result_path: Path | None
    log_path: Path
    exit_code: int
    """Harbor's exit code, or -1 when the trial timed out."""
    duration_sec: float
    timed_out: bool = False
    cleaned_projects: tuple[str, ...] = ()
    """Compose projects taken down after an abnormal end."""

    def passed(self, threshold: float = 1.0) -> bool:
        """True when the verifier gave a reward at or above ``threshold``."""
        return self.reward is not None and self.reward >= threshold


def harbor_bin() -> Sequence[str]:
    """Resolve the Harbor command, honouring ``LOOPHOUND_HARBOR_BIN``.

    The override names an executable only, not a command line; wrap a
    multi-word command in a script if one is needed.
    """
    override = os.environ.get(HARBOR_BIN_ENV)
    if override:
        return (override,)
    found = shutil.which("harbor")
    if found is None:
        raise RunnerError(f"harbor not found on PATH; install it or set {HARBOR_BIN_ENV}")
    return (found,)


def validate_job_name(job_name: str) -> None:
    """Allow only plain names that stay inside the jobs directory on any OS.

    Letters, digits, ``.``, ``_`` and ``-``, starting with a letter or digit,
    not ending with ``.``, at most 100 characters, and not a reserved
    Windows device name.
    """
    if not _JOB_NAME_RE.match(job_name):
        raise RunnerError(
            f"invalid job name {job_name!r}: use letters, digits, '.', '_' or '-', "
            "starting with a letter or digit"
        )
    if job_name.split(".")[0].lower() in _WINDOWS_RESERVED:
        raise RunnerError(f"invalid job name {job_name!r}: reserved on Windows")


def build_harbor_command(
    task_dir: Path,
    *,
    agent: str,
    jobs_dir: Path,
    job_name: str,
    model: str | None = None,
    extra_args: Sequence[str] = (),
) -> list[str]:
    """Build the ``harbor run`` arguments for a single trial."""
    validate_job_name(job_name)
    command = [
        *harbor_bin(),
        "run",
        "--path",
        str(task_dir),
        "--agent",
        agent,
        "--jobs-dir",
        str(jobs_dir),
        "--job-name",
        job_name,
        "--n-samples",
        "1",
        "--n-concurrent",
        "1",
        "--max-retries",
        "0",
        "--yes",
    ]
    if model is not None:
        command.extend(["--model", model])
    command.extend(extra_args)
    return command


def run_trial(
    task_dir: Path,
    *,
    agent: str,
    jobs_dir: Path,
    job_name: str,
    model: str | None = None,
    timeout_sec: float = 1800.0,
    extra_args: Sequence[str] = (),
) -> TrialOutcome:
    """Run one trial and read its reward.

    Raises ``RunnerError`` only when the trial cannot start: a bad or reused
    job name, Harbor missing, or outputs that cannot be written. A trial that
    errors, times out or produces no reward comes back with ``reward=None``;
    the caller decides what that means. On an interrupt (Ctrl-C) the trial's
    processes and containers are stopped before the interrupt propagates.
    """
    task_dir = Path(task_dir)
    jobs_dir = Path(jobs_dir)
    command = build_harbor_command(
        task_dir,
        agent=agent,
        jobs_dir=jobs_dir,
        job_name=job_name,
        model=model,
        extra_args=extra_args,
    )
    job_dir = jobs_dir / job_name
    if job_dir.exists():
        raise RunnerError(
            f"job folder already exists: {job_dir}. Harbor would resume it and skip "
            "finished trials; use a new job name."
        )
    # Logs live in their own folder: a job name can never start with "_", so
    # a log can never collide with a job folder.
    log_path = jobs_dir / LOGS_DIRNAME / f"{job_name}.log"
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_file = log_path.open("w", encoding="utf-8", newline="\n")
    except OSError as exc:
        raise RunnerError(f"could not write job outputs under {jobs_dir}: {exc}") from exc

    trial_prefix = trial_name_prefix(task_dir)
    started = time.monotonic()
    exit_code, timed_out = -1, False
    cleaned: tuple[str, ...] = ()
    with log_file:
        projects_before = list_compose_projects(log_file)
        _note(log_file, "")  # flush runner lines before the child writes
        process: subprocess.Popen[bytes] | None = None
        try:
            process = _start(command, log_file)
            exit_code, timed_out = _wait(process, timeout_sec)
            if timed_out:
                _note(log_file, f"timed out after {timeout_sec:.0f}s")
            if timed_out or exit_code != 0:
                # Docker CLI children may outlive a failed Harbor; stop them
                # before taking the compose project down.
                _stop_tree(process)
                cleaned = cleanup_trial_projects(job_dir, trial_prefix, projects_before, log_file)
        except BaseException as exc:
            # Ctrl-C, or an error anywhere above including during cleanup.
            # The child runs in its own process group and did not get the
            # signal: stop it and its containers, then let the error through.
            if process is not None:
                _note(log_file, f"stopping the trial after {type(exc).__name__}")
                _stop_tree(process)
                cleanup_trial_projects(job_dir, trial_prefix, projects_before, log_file)
            raise
    duration_sec = time.monotonic() - started

    result_path = find_result(jobs_dir, job_name)
    reward = read_reward(result_path) if result_path is not None else None
    return TrialOutcome(
        reward=reward,
        result_path=result_path,
        log_path=log_path,
        exit_code=exit_code,
        duration_sec=duration_sec,
        timed_out=timed_out,
        cleaned_projects=cleaned,
    )


def _note(log_file: TextIO, message: str) -> None:
    """Write a runner line to the trial log and flush it.

    Harbor writes to the same file through its own handle, so unflushed
    runner lines would land out of order.
    """
    if message:
        log_file.write(f"[loophound] {message}\n")
    log_file.flush()


def _start(command: Sequence[str], log_file: TextIO) -> subprocess.Popen[bytes]:
    """Start the command in its own process group, so it can be killed as one."""
    try:
        if sys.platform == "win32":
            return subprocess.Popen(  # noqa: S603 - fixed command, no shell
                command,
                stdin=subprocess.DEVNULL,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
            )
        return subprocess.Popen(  # noqa: S603 - fixed command, no shell
            command,
            stdin=subprocess.DEVNULL,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except OSError as exc:
        raise RunnerError(f"could not start harbor: {exc}") from exc


def _wait(process: subprocess.Popen[bytes], timeout_sec: float) -> tuple[int, bool]:
    """Wait for the process. Returns ``(exit_code, timed_out)``."""
    try:
        return process.wait(timeout=timeout_sec), False
    except subprocess.TimeoutExpired:
        _stop_tree(process)
        return -1, True


def _stop_tree(process: subprocess.Popen[bytes]) -> None:
    """Stop the process and everything in its group; never raises.

    This stops Harbor and the Docker CLI processes under it, not the
    containers themselves (those belong to the Docker daemon). On POSIX the
    group is signalled even when Harbor has already exited, so orphaned
    children die too. On Windows ``taskkill /T`` cannot reach children whose
    parent has exited; compose cleanup is the safeguard there.
    """
    if process.poll() is not None:
        if sys.platform != "win32":
            killpg = getattr(os, "killpg", None)
            if killpg is not None:
                with contextlib.suppress(OSError):
                    killpg(process.pid, signal.SIGKILL)
        return
    if sys.platform == "win32":
        taskkill = shutil.which("taskkill") or "taskkill"
        try:
            subprocess.run(  # noqa: S603 - fixed command, no shell
                [taskkill, "/PID", str(process.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=_KILL_WAIT_SEC,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            process.kill()
    else:
        _signal_group(process, signal.SIGTERM)
        try:
            process.wait(timeout=_KILL_WAIT_SEC)
            return
        except subprocess.TimeoutExpired:
            _signal_group(process, signal.SIGKILL)
    try:
        process.wait(timeout=_KILL_WAIT_SEC)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def _signal_group(process: subprocess.Popen[bytes], sig: int) -> None:
    killpg = getattr(os, "killpg", None)
    try:
        if killpg is not None:
            killpg(process.pid, sig)
        else:  # pragma: no cover - POSIX-only branch guard
            process.send_signal(sig)
    except OSError:
        process.kill()


def _sanitize_project_name(name: str) -> str:
    """Docker Compose project naming, as Harbor applies it."""
    name = name.lower()
    if not re.match(r"^[a-z0-9]", name):
        name = "0" + name
    return re.sub(r"[^a-z0-9_-]", "-", name)


def compose_project_prefix(trial_name: str) -> str:
    """Compose project name prefix Harbor uses for one trial's containers.

    Harbor names the project after ``<trial_name>__env`` (and
    ``<trial_name>__verifier__...`` for a separate verifier), sanitised.
    """
    return _sanitize_project_name(trial_name) + "__"


def trial_name_prefix(task_dir: Path) -> str:
    """Compose project prefix shared by every trial of this task folder.

    Used only before Harbor has created the trial folder (for example when
    a timeout hits during the image build), so the exact trial is unknown.
    """
    task_name = Path(task_dir).resolve().name[:_TRIAL_TASK_NAME_LEN].rstrip("_-")
    return _sanitize_project_name(task_name) + "__"


def select_trial_projects(
    trial_names: Iterable[str],
    projects: Iterable[str],
    *,
    task_prefix: str | None = None,
    projects_before: Iterable[str] = (),
) -> list[str]:
    """Pick the compose projects that belong to this run's trial.

    A project matches when it carries the prefix of a known trial folder,
    or when it appeared after the run started and carries the task's prefix
    (the trial folder may not exist yet).
    """
    prefixes = [compose_project_prefix(name) for name in trial_names]
    existed = set(projects_before)
    chosen = set()
    for project in set(projects):
        if any(project.startswith(prefix) for prefix in prefixes) or (
            task_prefix is not None
            and project not in existed
            and _TRIAL_PROJECT_RE.match(project[len(task_prefix) :]) is not None
            and project.startswith(task_prefix)
        ):
            chosen.add(project)
    return sorted(chosen)


def list_compose_projects(log_file: TextIO) -> list[str] | None:
    """Names of all compose projects, or None when they cannot be listed."""
    docker = shutil.which("docker")
    if docker is None:
        _note(log_file, "docker not found on PATH")
        return None
    try:
        listed = subprocess.run(  # noqa: S603 - fixed command, no shell
            [docker, "compose", "ls", "--all", "--format", "json"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=_DOCKER_CMD_TIMEOUT_SEC,
            check=False,
        )
        if listed.returncode != 0:
            _note(log_file, f"could not list compose projects: docker exited {listed.returncode}")
            return None
        entries = json.loads(listed.stdout)
        return [str(entry["Name"]) for entry in entries]
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError, KeyError, TypeError) as exc:
        _note(log_file, f"could not list compose projects: {exc}")
        return None


def cleanup_trial_projects(
    job_dir: Path,
    task_prefix: str,
    projects_before: Sequence[str] | None,
    log_file: TextIO,
) -> tuple[str, ...]:
    """Take down compose projects left behind by this run's trial.

    Failures are logged, never raised: cleanup must not hide the trial's
    own outcome. When the projects present before the run are unknown, only
    projects tied to a trial folder are touched, never by task prefix alone.
    """
    trial_names = _trial_folder_names(job_dir, log_file)
    projects = list_compose_projects(log_file)
    if projects is None:
        _note(log_file, "cleanup skipped")
        return ()
    selected = select_trial_projects(
        trial_names,
        projects,
        # The task prefix is a fallback for a trial that has no folder yet.
        # Once the folder exists it names the exact trial, so nothing else
        # can be swept up.
        task_prefix=task_prefix if projects_before is not None and not trial_names else None,
        projects_before=projects_before or (),
    )
    docker = shutil.which("docker")
    if docker is None:  # pragma: no cover - listed above, so docker exists
        return ()
    cleaned: list[str] = []
    for project in selected:
        try:
            down = subprocess.run(  # noqa: S603 - fixed command, no shell
                [docker, "compose", "-p", project, "down", "--volumes", "--remove-orphans"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=_DOCKER_CMD_TIMEOUT_SEC,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            _note(log_file, f"cleanup of {project} failed: {exc}")
            continue
        if down.returncode == 0:
            cleaned.append(project)
            _note(log_file, f"took down compose project {project}")
        else:
            _note(log_file, f"cleanup of {project} exited {down.returncode}")
    return tuple(cleaned)


def _trial_folder_names(job_dir: Path, log_file: TextIO) -> list[str]:
    try:
        if not job_dir.is_dir():
            return []
        return [path.name for path in job_dir.iterdir() if path.is_dir() and not is_link(path)]
    except OSError as exc:
        _note(log_file, f"could not read trial folders in {job_dir}: {exc}")
        return []


def find_result(jobs_dir: Path, job_name: str) -> Path | None:
    """Return the trial's ``result.json``, written by Harbor itself.

    Only ``<job>/<trial>/result.json`` counts. Deeper folders hold files
    copied out of the container, which the agent under test controls, and
    the job-level ``result.json`` has no rewards. One trial is expected
    (one sample, no retries); anything else is ambiguous and returns None.
    """
    job_dir = Path(jobs_dir) / job_name
    if not job_dir.is_dir():
        return None
    found: list[Path] = []
    try:
        trial_dirs = list(job_dir.iterdir())
    except OSError:
        return None
    for trial_dir in trial_dirs:
        try:
            if is_link(trial_dir) or not trial_dir.is_dir():
                continue
            candidate = trial_dir / RESULT_FILENAME
            if candidate.is_file() and not is_link(candidate):
                found.append(candidate)
        except OSError:
            continue
    return found[0] if len(found) == 1 else None


def read_reward(result_path: Path) -> float | None:
    """Read the verifier reward from a Harbor ``result.json``.

    Harbor stores rewards as a name-to-value map. ``reward`` is the
    conventional key; a map with exactly one other key is accepted too.
    Anything ambiguous, malformed or non-finite returns None, never a guess.
    """
    try:
        with open_no_follow(Path(result_path)) as f:
            data = json.loads(f.read().decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        # ValueError covers JSONDecodeError, UnicodeDecodeError and integers
        # too long to parse.
        return None
    if not isinstance(data, dict):
        return None
    verifier_result = data.get("verifier_result")
    if not isinstance(verifier_result, dict):
        return None
    rewards = verifier_result.get("rewards")
    if not isinstance(rewards, dict) or not rewards:
        return None
    if "reward" in rewards:
        value = rewards["reward"]
    elif len(rewards) == 1:
        value = next(iter(rewards.values()))
    else:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        reward = float(value)
    except OverflowError:
        return None
    if not math.isfinite(reward):
        return None
    return reward
