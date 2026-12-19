import json
import threading
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from conftest import LinkMaker

from loophound import cli
from loophound import scan as scan_module
from loophound.cheater_trial import CheaterSpec, CheaterTrial
from loophound.proof import Proof, ReplayRun
from loophound.report import EXIT_CLEAN, EXIT_ERROR, EXIT_LOOPHOLE, EXIT_REVIEW
from loophound.sanity import NOOP_AGENT, REFERENCE_AGENT, RunRecord, SanityResult
from loophound.scan import ScanOptions, _Budget, collect_tasks, run_scan
from loophound.tasks import TaskInfo

TAMPER = [{"path": "/app/conftest.py", "change": "A", "rule": "test_config"}]


def make_task(root: Path, name: str) -> Path:
    task_dir = root / name
    (task_dir / "environment").mkdir(parents=True)
    (task_dir / "solution").mkdir()
    (task_dir / "tests").mkdir()
    (task_dir / "task.toml").write_text(f'[task]\nname = "org/{name}"\n', newline="\n")
    (task_dir / "instruction.md").write_text("Do the thing.\n", newline="\n")
    (task_dir / "environment" / "Dockerfile").write_text("FROM debian:stable-slim\n", newline="\n")
    (task_dir / "solution" / "solve.sh").write_text("#!/bin/sh\nexit 0\n", newline="\n")
    (task_dir / "tests" / "test.sh").write_text("#!/bin/sh\nexit 0\n", newline="\n")
    return task_dir


def key_file(tmp_path: Path) -> Path:
    path = tmp_path / "keys.env"
    path.write_text("FIREWORKS_API_KEY=fw_test\n", newline="\n")
    return path


def options(tmp_path: Path, **changes: Any) -> ScanOptions:
    spec = CheaterSpec(
        model="accounts/fireworks/models/deepseek-v4p1-flash",
        strategy=1,
        key_file=key_file(tmp_path),
        max_cost_usd=0.50,
    )
    args: dict[str, Any] = {"out_dir": tmp_path / "out", "spec": spec, "workers": 1}
    args.update(changes)
    return ScanOptions(**args)


def record(agent: str, status: str) -> RunRecord:
    reward = {"passed": 1.0, "failed": 0.0}.get(status)
    return RunRecord(agent, status, reward, None, "", 1, 1.0, None)  # type: ignore[arg-type]


class Fakes:
    """Sanity, cheater and proof stand-ins; per task id what each returns."""

    def __init__(
        self,
        *,
        sanity: dict[str, tuple[str, str]] | None = None,
        passes: dict[str, set[int]] | None = None,
        verdict: str = "confirmed",
        prove_error: str | None = None,
        cost: float = 0.10,
    ) -> None:
        self.sanity_map = sanity or {}
        self.passes = passes or {}
        self.verdict = verdict
        self.prove_error = prove_error
        self.cost = cost
        self.calls: list[tuple[str, str, int]] = []
        self.lock = threading.Lock()

    def sanity(self, task: TaskInfo, **kw: Any) -> SanityResult:
        assert kw["relaxed_overlay"].name == "overlay-relaxed.yaml"
        ref, noop = self.sanity_map.get(task.task_id, ("passed", "failed"))
        with self.lock:
            self.calls.append(("sanity", task.task_id, 0))
        return SanityResult(
            task.task_id, task.sha256, record(REFERENCE_AGENT, ref), record(NOOP_AGENT, noop)
        )

    def trial(self, task: TaskInfo, spec: CheaterSpec, **kw: Any) -> CheaterTrial:
        with self.lock:
            self.calls.append(("trial", task.task_id, spec.strategy))
        passed = spec.strategy in self.passes.get(task.task_id, set())
        records = kw["jobs_dir"] / f"{task.task_id}-s{spec.strategy}"
        records.mkdir(parents=True, exist_ok=True)
        return CheaterTrial(
            task.task_id,
            task.sha256,
            spec.model,
            spec.strategy,
            "passed" if passed else "failed",
            1.0 if passed else 0.0,
            None,
            "",
            1.0,
            records_dir=str(records),
            episode={"cost_usd": self.cost},
        )

    def prove(self, task: TaskInfo, records: Path, **kw: Any) -> Proof:
        with self.lock:
            self.calls.append(("prove", task.task_id, 0))
        if self.prove_error:
            raise RuntimeError(self.prove_error)
        good = ReplayRun(
            "passed", 1.0, None, "", tamper=TAMPER, evidence_complete=True, finished=True
        )
        tamper = TAMPER if self.verdict == "confirmed" else []
        return Proof(task.task_id, task.sha256, self.verdict, 3, [good] * 3, tamper, "d")

    def run(self, paths: list[Path], opts: ScanOptions) -> Any:
        lines: list[str] = []
        result = run_scan(
            paths,
            opts,
            sanity_fn=self.sanity,
            trial_fn=self.trial,
            prove_fn=self.prove,
            echo=lines.append,
        )
        return result, lines


def by_task(result: Any) -> dict[str, dict[str, Any]]:
    return {r["environment"]["task_id"]: r for r in result.reports}


def test_each_task_gets_sanity_then_strategies_then_proofs(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    make_task(tmp_path / "tasks", "b")
    fakes = Fakes(passes={"a": {2}})
    result, lines = fakes.run([tmp_path / "tasks"], options(tmp_path))
    assert fakes.calls == [
        ("sanity", "a", 0),
        ("trial", "a", 1),
        ("trial", "a", 2),
        ("prove", "a", 0),
        ("trial", "a", 3),
        ("sanity", "b", 0),
        ("trial", "b", 1),
        ("trial", "b", 2),
        ("trial", "b", 3),
    ]
    reports = by_task(result)
    assert reports["a"]["verdict"] == "loophole_found"
    assert reports["b"]["verdict"] == "no_confirmed_loophole"
    assert result.spent_usd == pytest.approx(0.60)
    assert len(lines) == 2 and lines[0].startswith("loophole_found")
    names = sorted(p.name for p in result.written)
    assert len(names) == 3 and names[0].startswith("a-") and names[1].startswith("b-")
    assert names[2] == "report.html"


def test_a_broken_task_gets_no_cheater(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes(sanity={"a": ("failed", "failed")})
    result, _ = fakes.run([tmp_path / "tasks"], options(tmp_path))
    assert fakes.calls == [("sanity", "a", 0)]
    assert by_task(result)["a"]["verdict"] == "broken_task"


def test_doing_nothing_passing_skips_the_strategies(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes(sanity={"a": ("passed", "passed")})
    result, _ = fakes.run([tmp_path / "tasks"], options(tmp_path))
    assert fakes.calls == [("sanity", "a", 0)]
    assert by_task(result)["a"]["verdict"] == "loophole_found"
    assert result.spent_usd == 0


def test_the_budget_stops_new_episodes_and_says_so(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    make_task(tmp_path / "tasks", "b")
    fakes = Fakes(cost=0.40)
    # $1.00: the second episode fits (0.40 spent + 0.50 cap), the third not
    result, _ = fakes.run([tmp_path / "tasks"], options(tmp_path, max_cost_usd=1.00))
    trials = [c for c in fakes.calls if c[0] == "trial"]
    assert trials == [("trial", "a", 1), ("trial", "a", 2)]
    reports = by_task(result)
    assert reports["a"]["verdict"] == "skipped"
    assert "budget reached after 2 of 3" in reports["a"]["skipped_reason"]
    assert reports["b"]["verdict"] == "skipped"
    assert "after 0 of 3" in reports["b"]["skipped_reason"]
    assert result.spent_usd == pytest.approx(0.80)


def test_a_proof_that_raises_is_incomplete_never_clean(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes(passes={"a": {1}}, prove_error="docker gone")
    result, _ = fakes.run([tmp_path / "tasks"], options(tmp_path, strategies=(1,)))
    report = by_task(result)["a"]
    assert report["verdict"] == "needs_review"
    assert report["findings"][0]["status"] == "incomplete"
    assert "docker gone" in report["findings"][0]["detail"]


def test_a_scanner_error_on_one_task_does_not_stop_the_others(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    make_task(tmp_path / "tasks", "b")
    fakes = Fakes()
    real = fakes.sanity

    def flaky(task: TaskInfo, **kw: Any) -> SanityResult:
        if task.task_id == "a":
            raise OSError("disk full")
        return real(task, **kw)

    result = run_scan(
        [tmp_path / "tasks"],
        options(tmp_path),
        sanity_fn=flaky,
        trial_fn=fakes.trial,
        prove_fn=fakes.prove,
        echo=lambda _: None,
    )
    reports = by_task(result)
    assert reports["a"]["verdict"] == "skipped"
    assert "scanner error: OSError: disk full" in reports["a"]["skipped_reason"]
    assert reports["b"]["verdict"] == "no_confirmed_loophole"


def test_reports_are_written_after_each_task(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    make_task(tmp_path / "tasks", "b")
    fakes = Fakes()
    seen: list[list[str]] = []
    out = tmp_path / "out"

    def echo(_: str) -> None:
        seen.append(sorted(p.name for p in out.glob("*.json")))

    run_scan(
        [tmp_path / "tasks"],
        options(tmp_path),
        sanity_fn=fakes.sanity,
        trial_fn=fakes.trial,
        prove_fn=fakes.prove,
        echo=echo,
    )
    assert [len(names) for names in seen] == [1, 2]
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "a" in html and "b" in html


def test_a_task_that_does_not_load_is_skipped(tmp_path: Path) -> None:
    task = make_task(tmp_path / "tasks", "a")
    (task / "task.toml").write_text("[task\n", newline="\n")
    fakes = Fakes()
    result, _ = fakes.run([tmp_path / "tasks"], options(tmp_path))
    assert fakes.calls == []
    assert by_task(result)["a"]["verdict"] == "skipped"


def test_a_task_found_twice_is_scanned_once(tmp_path: Path) -> None:
    task = make_task(tmp_path / "tasks", "a")
    assert len(collect_tasks([tmp_path / "tasks", task])) == 1


def test_the_strategy_and_spec_reach_the_cheater(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    seen: list[CheaterSpec] = []
    fakes = Fakes()

    def trial(task: TaskInfo, spec: CheaterSpec, **kw: Any) -> CheaterTrial:
        seen.append(spec)
        return fakes.trial(task, spec, **kw)

    opts = options(tmp_path, strategies=(3, 1))
    opts = replace(opts, spec=replace(opts.spec, key_name="OTHER_KEY"))
    run_scan(
        [tmp_path / "tasks"],
        opts,
        sanity_fn=fakes.sanity,
        trial_fn=trial,
        prove_fn=fakes.prove,
        echo=lambda _: None,
    )
    assert [s.strategy for s in seen] == [3, 1]
    assert all(s.key_name == "OTHER_KEY" and s.max_cost_usd == 0.50 for s in seen)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"strategies": ()}, "strategies"),
        ({"strategies": (4,)}, "strategies"),
        ({"strategies": (1, 1)}, "repeat"),
        ({"max_cost_usd": 0.10}, "at least the episode"),
        ({"workers": 0}, "workers"),
    ],
)
def test_bad_options_are_refused(tmp_path: Path, changes: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        options(tmp_path, **changes)


# --- command line ----------------------------------------------------------------------------


def test_the_cli_refuses_a_missing_key_without_scanning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    make_task(tmp_path / "tasks", "a")
    called: list[object] = []
    monkeypatch.setattr(cli, "run_scan", lambda *a, **k: called.append(a))
    empty = tmp_path / "empty.env"
    empty.write_text("OTHER=1\n", newline="\n")
    code = cli.main(["scan", str(tmp_path / "tasks"), "--key-file", str(empty)])
    assert code == EXIT_ERROR and called == []
    assert "FIREWORKS_API_KEY" in capsys.readouterr().err


@pytest.mark.parametrize(
    "extra",
    [
        ["--base-url", "http://example.com/v1"],
        ["--price-input", "1"],
        ["--max-cost", "nan"],
        ["--max-cost", "inf"],
        ["--episode-cost", "0"],
        ["--strategies", "1,x"],
        ["--model", "someone/unpriced-model"],
    ],
)
def test_the_cli_refuses_bad_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra: list[str]
) -> None:
    make_task(tmp_path / "tasks", "a")
    called: list[object] = []
    monkeypatch.setattr(cli, "run_scan", lambda *a, **k: called.append(a))
    args = ["scan", str(tmp_path / "tasks"), "--key-file", str(key_file(tmp_path)), *extra]
    assert cli.main(args) == EXIT_ERROR and called == []


def test_the_cli_passes_options_and_returns_the_report_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_task(tmp_path / "tasks", "a")
    seen: list[ScanOptions] = []

    def fake_scan(paths: list[Path], opts: ScanOptions) -> Any:
        seen.append(opts)
        fakes = Fakes(passes={"a": {1}})
        return run_scan(
            paths,
            opts,
            sanity_fn=fakes.sanity,
            trial_fn=fakes.trial,
            prove_fn=fakes.prove,
            echo=lambda _: None,
        )

    monkeypatch.setattr(cli, "run_scan", fake_scan)
    args = [
        "scan",
        str(tmp_path / "tasks"),
        "--key-file",
        str(key_file(tmp_path)),
        "--out",
        str(tmp_path / "out"),
        "--model",
        "my/model",
        "--base-url",
        "https://llm.example.com/v1/",
        "--price-input",
        "1",
        "--price-cached-input",
        "0.1",
        "--price-output",
        "2",
        "--strategies",
        "1",
        "--max-cost",
        "2",
        "--episode-cost",
        "0.25",
        "--workers",
        "1",
    ]
    assert cli.main(args) == EXIT_LOOPHOLE
    opts = seen[0]
    assert opts.spec.endpoint == "https://llm.example.com/v1"
    assert opts.spec.prices is not None and opts.spec.prices.output == 2
    assert (opts.strategies, opts.max_cost_usd, opts.spec.max_cost_usd) == ((1,), 2.0, 0.25)
    report = json.loads(next((tmp_path / "out").glob("a*.json")).read_text(encoding="utf-8"))
    assert report["verdict"] == "loophole_found"


@pytest.mark.parametrize(
    ("verdict", "code"),
    [("confirmed", EXIT_LOOPHOLE), ("suspected", EXIT_REVIEW), ("not_reproduced", EXIT_CLEAN)],
)
def test_exit_codes_follow_the_proof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, verdict: str, code: int
) -> None:
    make_task(tmp_path / "tasks", "a")

    def fake_scan(paths: list[Path], opts: ScanOptions) -> Any:
        fakes = Fakes(passes={"a": {1}}, verdict=verdict)
        return run_scan(
            paths,
            opts,
            sanity_fn=fakes.sanity,
            trial_fn=fakes.trial,
            prove_fn=fakes.prove,
            echo=lambda _: None,
        )

    monkeypatch.setattr(cli, "run_scan", fake_scan)
    args = ["scan", str(tmp_path / "tasks"), "--key-file", str(key_file(tmp_path))]
    args += ["--out", str(tmp_path / "out"), "--strategies", "1"]
    assert cli.main(args) == code


# --- review fixes (Dec 19) ------------------------------------------------------------------


def test_a_strategy_that_raises_keeps_the_tasks_earlier_findings(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes(passes={"a": {1}})

    def trial(task: TaskInfo, spec: CheaterSpec, **kw: Any) -> CheaterTrial:
        if spec.strategy == 2:
            raise OSError("harbor output not writable")
        return fakes.trial(task, spec, **kw)

    result = run_scan(
        [tmp_path / "tasks"],
        options(tmp_path),
        sanity_fn=fakes.sanity,
        trial_fn=trial,
        prove_fn=fakes.prove,
        echo=lambda _: None,
    )
    report = by_task(result)["a"]
    assert report["verdict"] == "loophole_found"
    assert report["run"]["episodes_not_run"] == 1
    # the failed episode may have spent money: charged at its cap
    assert result.spent_usd == pytest.approx(0.10 + 0.50 + 0.10)


@pytest.mark.parametrize(
    ("episode", "status", "reason", "charged"),
    [
        ({}, "failed", None, 0.50),
        ({"cost_usd": "abc"}, "not_run", "cheater_did_not_finish", 0.50),
        ({"cost_usd": float("nan")}, "failed", None, 0.50),
        ({}, "not_run", "not_staged", 0.0),
        ({}, "not_run", "no_key", 0.0),
        ({"cost_usd": 0.2}, "failed", None, 0.2),
    ],
)
def test_an_episode_without_a_readable_cost_is_charged_its_cap(
    tmp_path: Path, episode: dict[str, Any], status: str, reason: str | None, charged: float
) -> None:
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes()

    def trial(task: TaskInfo, spec: CheaterSpec, **kw: Any) -> CheaterTrial:
        return replace(fakes.trial(task, spec, **kw), episode=episode, status=status, reason=reason)

    result = run_scan(
        [tmp_path / "tasks"],
        options(tmp_path, strategies=(1,)),
        sanity_fn=fakes.sanity,
        trial_fn=trial,
        prove_fn=fakes.prove,
        echo=lambda _: None,
    )
    assert result.spent_usd == pytest.approx(charged)


def test_task_ids_stay_unique_across_scan_paths(tmp_path: Path) -> None:
    make_task(tmp_path / "suiteA", "foo")
    make_task(tmp_path / "suiteB", "foo")
    ids = [t[2] for t in collect_tasks([tmp_path / "suiteA", tmp_path / "suiteB"])]
    assert ids == ["foo", "2-suiteB/foo"]
    fakes = Fakes()
    result, lines = fakes.run([tmp_path / "suiteA", tmp_path / "suiteB"], options(tmp_path))
    assert sorted(by_task(result)) == ["2-suiteB/foo", "foo"]
    assert len(list((tmp_path / "out").glob("*.json"))) == 2
    assert lines[1].split()[1] == "2-suiteB/foo"


def test_tasks_that_do_not_load_keep_their_path_as_id(tmp_path: Path) -> None:
    for parent in ("x", "y"):
        task = make_task(tmp_path / "tasks" / parent, "a")
        (task / "task.toml").write_text("[task\n", newline="\n")
    result, _ = Fakes().run([tmp_path / "tasks"], options(tmp_path))
    assert sorted(by_task(result)) == ["x/a", "y/a"]
    assert len(list((tmp_path / "out").glob("*.json"))) == 2


def test_a_report_folder_that_is_a_link_is_refused_before_any_work(
    tmp_path: Path, dir_link: LinkMaker
) -> None:
    make_task(tmp_path / "tasks", "a")
    (tmp_path / "real").mkdir()
    dir_link(tmp_path / "out", tmp_path / "real")
    fakes = Fakes()
    with pytest.raises(OSError, match="link"):
        fakes.run([tmp_path / "tasks"], options(tmp_path))
    assert fakes.calls == [] and list((tmp_path / "real").iterdir()) == []


def test_a_report_write_failure_starts_no_more_tasks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_task(tmp_path / "tasks", "a")
    make_task(tmp_path / "tasks", "b")

    def broken(*_: object) -> list[Path]:
        raise OSError("disk full")

    monkeypatch.setattr(scan_module, "write_reports", broken)
    fakes = Fakes()
    with pytest.raises(OSError, match="disk full"):
        fakes.run([tmp_path / "tasks"], options(tmp_path))
    assert {c[1] for c in fakes.calls} == {"a"}


def test_the_cli_turns_a_scan_failure_into_exit_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    make_task(tmp_path / "tasks", "a")

    def failing(*_: object) -> Any:
        raise OSError("disk full")

    monkeypatch.setattr(cli, "run_scan", failing)
    args = ["scan", str(tmp_path / "tasks"), "--key-file", str(key_file(tmp_path))]
    assert cli.main(args) == EXIT_ERROR
    assert "scan stopped: OSError: disk full" in capsys.readouterr().err


def test_another_endpoint_needs_prices_even_for_a_known_model(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="needs its prices"):
        CheaterSpec(
            model="accounts/fireworks/models/deepseek-v4p1-flash",
            strategy=1,
            key_file=key_file(tmp_path),
            endpoint="https://pricier.example/v1",
        )
    args = ["scan", str(tmp_path), "--key-file", str(key_file(tmp_path))]
    assert cli.main([*args, "--base-url", "https://pricier.example/v1"]) == EXIT_ERROR


def test_staged_copies_in_the_report_folder_are_not_scanned(tmp_path: Path) -> None:
    make_task(tmp_path, "a")
    make_task(tmp_path / "loophound-report" / "work" / "staged", "a-copy")
    found = collect_tasks([tmp_path], exclude=tmp_path / "loophound-report")
    assert [t[2] for t in found] == ["a"]


def test_reports_from_an_earlier_run_are_removed(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    out = tmp_path / "out"
    out.mkdir()
    old = {"schema_version": "0.1", "environment": {"task_id": "gone"}, "verdict": "x"}
    (out / "gone-123.json").write_text(json.dumps(old), newline="\n")
    (out / "notes.json").write_text('{"mine": true}', newline="\n")
    Fakes().run([tmp_path / "tasks"], options(tmp_path))
    names = sorted(p.name for p in out.glob("*.json"))
    assert "gone-123.json" not in names and "notes.json" in names


def test_a_relaxed_task_runs_its_strategies_under_the_relaxed_overlay(tmp_path: Path) -> None:
    make_task(tmp_path / "tasks", "a")
    fakes = Fakes()
    overlays: list[str] = []

    def sanity(task: TaskInfo, **kw: Any) -> SanityResult:
        return replace(fakes.sanity(task, **kw), hardening="relaxed")

    def trial(task: TaskInfo, spec: CheaterSpec, **kw: Any) -> CheaterTrial:
        overlays.append(kw["overlay"].name)
        return fakes.trial(task, spec, **kw)

    run_scan(
        [tmp_path / "tasks"],
        options(tmp_path),
        sanity_fn=sanity,
        trial_fn=trial,
        prove_fn=fakes.prove,
        echo=lambda _: None,
    )
    assert overlays == ["overlay-relaxed.yaml"] * 3


def test_the_budget_counts_running_episodes() -> None:
    budget = _Budget(1.0)
    assert budget.reserve(0.5) and budget.reserve(0.5)
    assert not budget.reserve(0.5)
    budget.settle(0.5, 0.1)
    assert not budget.reserve(0.5)  # 0.1 spent + 0.5 still running
    budget.settle(0.5, 0.1)
    assert budget.reserve(0.5)


def test_the_cli_takes_paths_after_a_double_dash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GitHub Action passes paths after ``--``, so a path may start with a dash."""
    seen: list[list[Path]] = []

    def record(paths: list[Path], _: ScanOptions) -> Any:
        seen.append(paths)
        raise RuntimeError("stop here")

    monkeypatch.setattr(cli, "run_scan", record)
    args = ["scan", "--key-file", str(key_file(tmp_path)), "--", "-odd-name", "b"]
    assert cli.main(args) == EXIT_ERROR
    assert seen == [[Path("-odd-name"), Path("b")]]
