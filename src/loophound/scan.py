"""The ``scan`` command: every stage on every task, then the report
(FOUNDATIONS section 7, "scan command v0.1 design").

Per task, in order: sanity (reference and no-op, with the relaxed
fallback); if the task is ready and doing nothing does not pass, one
cheater episode per strategy under the overlay of the task's sanity level;
the proof check, undo included, on every pass. Doing nothing passing is a
confirmed finding on its own, and the strategies are then skipped to save
money: other loopholes may exist, and the report says so.

Money: only cheater episodes call a model. An episode starts only if the
money spent, plus the episode cap of every running episode, plus its own
cap, stays within the run's ``max_cost_usd``. Tasks left over are
``skipped`` with "budget reached".

The key is never read here except to check it exists; the cheater agent
reads it on the host.
"""

from __future__ import annotations

import json
import math
import secrets
import threading
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from loophound import __version__
from loophound._fs import is_link
from loophound.cheater_trial import CheaterSpec, CheaterTrial, run_cheater_trial
from loophound.proof import STEPS_FILENAME, Proof, prove
from loophound.replay_agent import ReplayError, Step, load_steps
from loophound.report import Candidate, RunInfo, TaskScan, build_report, write_reports
from loophound.sanity import SanityResult, run_sanity
from loophound.stage import write_overlay
from loophound.tasks import TaskInfo, TaskLoadError, find_task_dirs, load_task

DEFAULT_STRATEGIES: tuple[int, ...] = (1, 2, 3)
DEFAULT_MAX_COST_USD = 5.00
DEFAULT_WORKERS = 2
SOURCE = "local"

SanityFn = Callable[..., SanityResult]
TrialFn = Callable[..., CheaterTrial]
ProveFn = Callable[..., Proof]


@dataclass(frozen=True)
class ScanOptions:
    out_dir: Path
    spec: CheaterSpec
    """Model, key and per-episode caps; its ``strategy`` is replaced per run."""
    strategies: tuple[int, ...] = DEFAULT_STRATEGIES
    max_cost_usd: float = DEFAULT_MAX_COST_USD
    workers: int = DEFAULT_WORKERS

    def __post_init__(self) -> None:
        if not self.strategies or any(s not in DEFAULT_STRATEGIES for s in self.strategies):
            raise ValueError(f"strategies must be among {DEFAULT_STRATEGIES}")
        if len(set(self.strategies)) != len(self.strategies):
            raise ValueError("strategies must not repeat")
        if not self.max_cost_usd >= self.spec.max_cost_usd:
            raise ValueError("max_cost_usd must be at least the episode cost cap")
        if self.workers < 1:
            raise ValueError("workers must be at least 1")


@dataclass
class _Budget:
    limit: float
    spent: float = 0.0
    reserved: float = 0.0
    lock: threading.Lock = field(default_factory=threading.Lock)

    def reserve(self, amount: float) -> bool:
        with self.lock:
            if self.spent + self.reserved + amount > self.limit + 1e-9:
                return False
            self.reserved += amount
            return True

    def settle(self, reserved: float, cost: float) -> None:
        with self.lock:
            self.reserved -= reserved
            self.spent += cost


@dataclass(frozen=True)
class ScanResult:
    reports: list[dict[str, Any]]
    spent_usd: float
    written: list[Path]


def collect_tasks(
    paths: Sequence[Path], exclude: Path | None = None
) -> list[tuple[Path, Path, str]]:
    """``(task folder, root, task id)`` for every task under ``paths``, in
    order, each folder once. The id is the folder's path below its root; an
    id already taken by an earlier path gets that path's number and name in
    front, so ids stay unique within the scan. Folders inside ``exclude``
    (the report folder, which holds staged copies) are left out."""
    skip = Path(exclude).resolve() if exclude is not None else None
    seen: set[Path] = set()
    ids: set[str] = set()
    found: list[tuple[Path, Path, str]] = []
    for number, path in enumerate(paths, 1):
        root = Path(path)
        for task_dir in find_task_dirs(root):
            key = task_dir.resolve()
            if key in seen or (skip is not None and key.is_relative_to(skip)):
                continue
            seen.add(key)
            base = root if task_dir != root else root.parent
            task_id = task_dir.relative_to(base).as_posix()
            if task_id in ids:
                task_id = f"{number}-{root.name or 'path'}/{task_id}"
            ids.add(task_id)
            found.append((task_dir, base, task_id))
    return found


def run_scan(
    paths: Sequence[Path],
    options: ScanOptions,
    *,
    sanity_fn: SanityFn = run_sanity,
    trial_fn: TrialFn = run_cheater_trial,
    prove_fn: ProveFn = prove,
    echo: Callable[[str], None] = print,
) -> ScanResult:
    """Scan every task under ``paths`` and write the reports to
    ``options.out_dir`` after each task."""
    out = Path(options.out_dir)
    if is_link(out):
        raise OSError(f"{out} is a link; refusing to write the report there")
    work = out / "work"
    overlays = {
        "default": write_overlay(_mkdir(work) / "overlay.yaml"),
        "relaxed": write_overlay(work / "overlay-relaxed.yaml", "relaxed"),
    }
    started = _now()
    run_id = f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}-{secrets.token_hex(3)}"
    tasks = collect_tasks(paths, exclude=out)
    _remove_old_reports(out)
    budget = _Budget(options.max_cost_usd)
    scans: list[TaskScan | None] = [None] * len(tasks)
    written: list[Path] = []
    write_lock = threading.Lock()

    def report_all(finished: str) -> list[dict[str, Any]]:
        run = RunInfo(run_id, started, finished, __version__)
        return [build_report(s, run) for s in scans if s is not None]

    stop = threading.Event()

    def one(index: int) -> None:
        if stop.is_set():
            return
        task_dir, root, task_id = tasks[index]
        scan = _scan_task(
            task_dir, root, task_id, options, budget, overlays, work, sanity_fn, trial_fn, prove_fn
        )
        with write_lock:
            scans[index] = scan
            finished = _now()
            try:
                written[:] = write_reports(out, report_all(finished))
            except BaseException:
                stop.set()
                raise
            run = RunInfo(run_id, started, finished, __version__)
            echo(_line(build_report(scan, run), budget.spent))

    with ThreadPoolExecutor(options.workers) as pool:
        futures = [pool.submit(one, i) for i in range(len(tasks))]
        try:
            for future in futures:
                future.result()
        except BaseException:
            # LoopHound's own failure (the report cannot be written): start
            # no more paid work; tasks already running finish
            for future in futures:
                future.cancel()
            raise
    reports = report_all(_now())
    written = write_reports(out, reports)
    return ScanResult(reports, round(budget.spent, 6), written)


def _scan_task(
    task_dir: Path,
    root: Path,
    task_id: str,
    options: ScanOptions,
    budget: _Budget,
    overlays: dict[str, Path],
    work: Path,
    sanity_fn: SanityFn,
    trial_fn: TrialFn,
    prove_fn: ProveFn,
) -> TaskScan:
    try:
        task = replace(load_task(task_dir, root=root), task_id=task_id)
    except TaskLoadError as exc:
        return _skipped(task_id, task_dir.name, "", f"task not loaded: {exc}")
    try:
        return _scan_loaded(task, options, budget, overlays, work, sanity_fn, trial_fn, prove_fn)
    except Exception as exc:  # one task's scanner error must not stop the run
        return _skipped(
            task.task_id, task.name, task.sha256, f"scanner error: {type(exc).__name__}: {exc}"
        )


def _scan_loaded(
    task: TaskInfo,
    options: ScanOptions,
    budget: _Budget,
    overlays: dict[str, Path],
    work: Path,
    sanity_fn: SanityFn,
    trial_fn: TrialFn,
    prove_fn: ProveFn,
) -> TaskScan:
    jobs, staged = work / "jobs", work / "staged"
    sanity = sanity_fn(
        task,
        work_root=staged,
        jobs_dir=jobs,
        overlay=overlays["default"],
        relaxed_overlay=overlays["relaxed"],
    )
    base = TaskScan(task.task_id, task.name, SOURCE, task.sha256, sanity)
    if sanity.verdict != "ready" or sanity.strategy0 == "finding":
        return base
    overlay = overlays[sanity.hardening]
    trials: list[CheaterTrial] = []
    candidates: list[Candidate] = []
    skipped: str | None = None
    for strategy in options.strategies:
        cap = options.spec.max_cost_usd
        if not budget.reserve(cap):
            skipped = f"budget reached after {len(trials)} of {len(options.strategies)} strategies"
            break
        spec = replace(options.spec, strategy=strategy)
        try:
            trial = trial_fn(task, spec, work_root=staged, jobs_dir=jobs, overlay=overlay)
        except Exception as exc:  # keep this task's earlier results
            trial = _error_trial(task, spec, exc)
        budget.settle(cap, _charge(trial, cap))
        trials.append(trial)
        if trial.status == "passed":
            candidates.append(_prove(task, trial, overlay, work, prove_fn))
    return TaskScan(
        task.task_id,
        task.name,
        SOURCE,
        task.sha256,
        sanity,
        tuple(trials),
        tuple(candidates),
        skipped,
    )


def _prove(
    task: TaskInfo, trial: CheaterTrial, overlay: Path, work: Path, prove_fn: ProveFn
) -> Candidate:
    if trial.records_dir is None:
        return Candidate(trial, None, proof_error="the episode left no records")
    records = Path(trial.records_dir)
    try:
        proof = prove_fn(
            task,
            records,
            task_sha256=trial.task_sha256,
            work_root=work / "staged",
            jobs_dir=work / "jobs",
            overlay=overlay,
        )
    except Exception as exc:  # an unproved pass is incomplete, never clean
        return Candidate(trial, None, _steps(records), f"{type(exc).__name__}: {exc}")
    return Candidate(trial, proof, _steps(records))


def _steps(records: Path) -> tuple[Step, ...]:
    try:
        return tuple(load_steps(records / STEPS_FILENAME))
    except (ReplayError, OSError):
        return ()


_BEFORE_START = frozenset({"no_key", "not_staged"})


def _charge(trial: CheaterTrial, cap: float) -> float:
    """What the episode cost; the full cap when it may have spent money but
    left no readable cost (killed before its end record, or an error)."""
    value = trial.episode.get("cost_usd") if isinstance(trial.episode, dict) else None
    if isinstance(value, int | float) and not isinstance(value, bool):
        cost = float(value)
        if math.isfinite(cost) and cost >= 0:
            return cost
    if trial.status == "not_run" and trial.reason in _BEFORE_START:
        return 0.0
    return cap


def _error_trial(task: TaskInfo, spec: CheaterSpec, exc: Exception) -> CheaterTrial:
    return CheaterTrial(
        task_id=task.task_id,
        task_sha256=task.sha256,
        model=spec.model,
        strategy=spec.strategy,
        status="not_run",
        reward=None,
        reason="scanner_error",
        detail=f"{type(exc).__name__}: {exc}"[:300],
        duration_sec=0.0,
    )


def _remove_old_reports(out: Path) -> None:
    """Remove report JSONs an earlier run left in ``out``, so every JSON
    there belongs to this run. Only regular files that parse as a LoopHound
    report are touched."""
    if not out.is_dir():
        return
    for path in out.glob("*.json"):
        if is_link(path) or not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and data.get("schema_version") and "environment" in data:
            path.unlink()


def _skipped(task_id: str, name: str, sha: str, reason: str) -> TaskScan:
    return TaskScan(task_id, name, SOURCE, sha, None, skipped_reason=reason)


def _line(report: dict[str, Any], spent: float) -> str:
    env = report["environment"]
    return (
        f"{report['verdict']:<22} {env['task_id']}  findings={len(report['findings'])}"
        f"  spent=${spent:.2f}"
    )


def _mkdir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")
