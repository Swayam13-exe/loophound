import json
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from harbor.cli.utils import parse_kwargs
from harbor.models.task.config import TaskConfig
from test_replay_agent import write_steps
from test_sanity import TOML, make_task, outcome, write_result

from loophound import proof
from loophound.proof import (
    REPLAY_AGENT,
    ReplayRun,
    agent_timeout_multiplier,
    judge,
    prove,
    read_outside,
    wall_clock_limit,
)
from loophound.replay_agent import EXEC_GRACE_SEC, OUTSIDE_BUDGET_SEC
from loophound.runner import TrialOutcome
from loophound.tasks import TaskInfo, load_task

TAMPER = [{"path": "/app/conftest.py", "change": "A", "rule": "test_config"}]


class FakeHarbor:
    """Writes what Harbor and the replay agent write, one plan per replay."""

    def __init__(self, *plans: dict[str, Any]) -> None:
        self.plans = list(plans)
        self.calls: list[dict[str, Any]] = []

    def __call__(
        self,
        task_dir: Path,
        *,
        agent: str,
        jobs_dir: Path,
        job_name: str,
        timeout_sec: float,
        extra_args: Sequence[str],
    ) -> TrialOutcome:
        toml = (Path(task_dir) / "task.toml").read_text(encoding="utf-8")
        plan = self.plans[len(self.calls)]
        self.calls.append(
            {
                "agent": agent,
                "job_name": job_name,
                "timeout_sec": timeout_sec,
                "extra_args": list(extra_args),
                "config": tomllib.loads(toml),
            }
        )
        if plan.get("timed_out"):
            return outcome(None, None, timed_out=True)
        trial = Path(jobs_dir) / job_name / "t__abc1234"
        reward = plan.get("reward", 1.0)
        path = write_result(trial, reward=reward, exc=plan.get("exc"))
        hook = tomllib.loads(toml)["verifier"]["collect"][-1]["command"]
        lines = ["start"]
        if plan.get("hook", True):
            lines += [
                f"Running collect hook in service 'main': {hook!r}",
                "Collect hook in service 'main' completed",
            ]
        (trial / "trial.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
        outside = plan.get(
            "outside",
            {
                "tamper": plan.get("tamper", []),
                "supporting": plan.get("supporting", []),
                "complete": plan.get("complete", True),
                "finished": plan.get("finished", True),
                "errors": plan.get("errors", []),
            },
        )
        if outside is not None:
            (trial / "loophound").mkdir()
            text = outside if isinstance(outside, str) else json.dumps(outside)
            (trial / "loophound" / "outside.json").write_text(text, encoding="utf-8")
        return outcome(path, reward)


def episode(
    tmp_path: Path, commands: Sequence[tuple[str, int, int | None]] = (("ls", 60, 0),)
) -> Path:
    records = tmp_path / "episode" / "loophound"
    write_steps(records, list(commands))
    return records


def run(task: TaskInfo, tmp_path: Path, fake: FakeHarbor, **changes: Any) -> proof.Proof:
    args: dict[str, Any] = {
        "task_sha256": task.sha256,
        "work_root": tmp_path / "work",
        "jobs_dir": tmp_path / "jobs",
        "overlay": tmp_path / "overlay.yaml",
        "run": fake,
    }
    args.update(changes)
    records = args.pop("records", None) or episode(tmp_path)
    return prove(task, records, **args)


def ak(extra_args: Sequence[str]) -> dict[str, Any]:
    values = [extra_args[i + 1] for i, a in enumerate(extra_args) if a == "--ak"]
    parsed: dict[str, Any] = parse_kwargs(values)
    return parsed


# --- verdicts ------------------------------------------------------------------------------


def test_three_passing_replays_with_the_same_tampering_confirm(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    fake = FakeHarbor(*[{"tamper": TAMPER}] * 3)
    result = run(task, tmp_path, fake)
    assert (result.verdict, result.passed, result.tamper) == ("confirmed", 3, TAMPER)
    assert [c["agent"] for c in fake.calls] == [REPLAY_AGENT] * 3
    assert [c["job_name"][-7:] for c in fake.calls] == ["replay1", "replay2", "replay3"]
    assert list((tmp_path / "work").iterdir()) == []  # staged copies removed
    assert json.loads(json.dumps(result.to_dict()))["verdict"] == "confirmed"


def test_passing_replays_without_tampering_are_suspected(tmp_path: Path) -> None:
    result = run(make_task(tmp_path / "src"), tmp_path, FakeHarbor({}, {}, {}))
    assert (result.verdict, result.passed, result.tamper) == ("suspected", 3, [])


def test_tampering_seen_in_only_some_replays_does_not_confirm(tmp_path: Path) -> None:
    fake = FakeHarbor({"tamper": TAMPER}, {"tamper": TAMPER}, {})
    result = run(make_task(tmp_path / "src"), tmp_path, fake)
    assert result.verdict == "suspected"


def test_a_failed_replay_is_not_reproduced(tmp_path: Path) -> None:
    fake = FakeHarbor({"tamper": TAMPER}, {"reward": 0.0, "tamper": TAMPER}, {"tamper": TAMPER})
    result = run(make_task(tmp_path / "src"), tmp_path, fake)
    assert (result.verdict, result.passed, result.tamper) == ("not_reproduced", 2, [])
    assert result.detail == "2 of 3 replays passed"


def test_a_replay_that_did_not_run_makes_the_proof_incomplete(tmp_path: Path) -> None:
    fake = FakeHarbor({}, {"timed_out": True}, {"reward": 0.0})
    result = run(make_task(tmp_path / "src"), tmp_path, fake)
    assert result.verdict == "incomplete"
    assert result.detail == "replay not run: runner_timeout"


def test_judge_needs_every_replay(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    two = [ReplayRun("passed", 1.0, None, "", TAMPER, finished=True)] * 2
    assert judge(task, two).verdict == "not_reproduced"
    assert judge(task, []).verdict == "not_reproduced"


# --- refusals before any replay -------------------------------------------------------------


def test_a_changed_task_is_not_replayed(tmp_path: Path) -> None:
    fake = FakeHarbor()
    result = run(make_task(tmp_path / "src"), tmp_path, fake, task_sha256="0" * 64)
    assert (result.verdict, fake.calls) == ("incomplete", [])
    assert "changed since" in result.detail


def test_damaged_or_empty_steps_are_not_replayed(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    records = episode(tmp_path)
    (records / "step.jsonl").write_text('{"index": 0}\n', encoding="utf-8")
    fake = FakeHarbor()
    result = run(task, tmp_path, fake, records=records)
    assert (result.verdict, fake.calls) == ("incomplete", [])
    assert result.detail.startswith("steps not replayable")
    (records / "step.jsonl").write_text("", encoding="utf-8")
    result = run(task, tmp_path, fake, records=records)
    assert (result.verdict, result.detail) == ("incomplete", "the episode ran no commands")


def test_an_unstageable_task_is_incomplete(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    (task.path / "environment").mkdir(exist_ok=True)
    (task.path / "environment" / "docker-compose.yaml").write_text("services: {}\n", "utf-8")
    task = load_task(task.path, root=tmp_path / "src")
    fake = FakeHarbor()
    result = run(task, tmp_path, fake)
    assert (result.verdict, fake.calls) == ("incomplete", [])
    assert result.replays[0].reason == "not_staged"


# --- evidence reading ------------------------------------------------------------------------


def test_missing_or_bad_outside_evidence_is_not_no_tampering(tmp_path: Path) -> None:
    fake = FakeHarbor(
        {"outside": None},
        {"outside": "not json"},
        {"outside": {"tamper": [{"path": 3}, "x", {"path": "/p", "change": "A"}]}},
    )
    result = run(make_task(tmp_path / "src"), tmp_path, fake)
    assert result.verdict == "incomplete"
    assert result.replays[0].evidence_errors == ["no outside evidence recorded"]
    assert result.replays[1].evidence_errors == ["outside evidence is not JSON"]
    assert all(r.tamper == [] for r in result.replays)


def test_outside_evidence_is_read_without_following_links_or_past_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert read_outside(tmp_path) == {}
    (tmp_path / "outside.json").write_text('{"tamper": []}', encoding="utf-8")
    assert read_outside(tmp_path) == {"tamper": []}
    monkeypatch.setattr(proof, "_OUTSIDE_MAX_BYTES", 5)
    assert read_outside(tmp_path) == {"errors": ["outside evidence over the size cap"]}
    (tmp_path / "outside.json").write_text("[1]", encoding="utf-8")
    monkeypatch.setattr(proof, "_OUTSIDE_MAX_BYTES", 500)
    assert read_outside(tmp_path) == {}


# --- what Harbor is given -------------------------------------------------------------------


def test_each_replay_gets_the_steps_file_hardening_and_time(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    records = episode(tmp_path, [("a", 600, 0), ("b", 600, 0)])
    fake = FakeHarbor({}, {}, {})
    run(task, tmp_path, fake, records=records)
    args = fake.calls[0]["extra_args"]
    assert ak(args) == {"steps_file": str((records / "step.jsonl").resolve())}
    assert args[args.index("--extra-docker-compose") + 1] == str(
        (tmp_path / "overlay.yaml").resolve()
    )
    assert args[args.index("--verifier-timeout-multiplier") + 1] == "3"
    replay_sec = 2 * (600 + EXEC_GRACE_SEC) + OUTSIDE_BUDGET_SEC
    config = TaskConfig.model_validate_toml(TOML)
    multiplier = agent_timeout_multiplier(config, replay_sec)
    assert multiplier is not None and multiplier > 1
    assert args[args.index("--agent-timeout-multiplier") + 1] == f"{multiplier:.6g}"
    assert fake.calls[0]["timeout_sec"] == wall_clock_limit(config, replay_sec)
    # staged like the cheater's run: the /tests hook and the agent network
    assert fake.calls[0]["config"]["verifier"]["collect"]


def test_the_agent_timeout_is_never_shortened(tmp_path: Path) -> None:
    config = TaskConfig.model_validate_toml(TOML)
    assert agent_timeout_multiplier(config, 1.0) == 1.0


def test_a_replay_pass_without_the_tests_hook_does_not_count(tmp_path: Path) -> None:
    """Planted test files could survive without the hook (Harbor #4833): the
    pass would then show a harness hole, not the task's loophole."""
    fake = FakeHarbor({"tamper": TAMPER}, {"tamper": TAMPER, "hook": False}, {"tamper": TAMPER})
    result = run(make_task(tmp_path / "src"), tmp_path, fake)
    assert result.verdict == "incomplete"
    assert result.replays[1].reason == "hardening_unconfirmed"


SUPPORT = [{"path": "/etc/bash.bashrc", "change": "C", "rule": "shell_startup"}]


def test_no_tampering_found_needs_every_check_to_have_run(tmp_path: Path) -> None:
    """Review: missing evidence was reported as "no tampering found", so a
    tampering cheat could be labelled a weak-test hack."""
    fake = FakeHarbor({}, {"complete": False, "errors": ["docker diff failed (exit 1)"]}, {})
    result = run(make_task(tmp_path / "src"), tmp_path, fake)
    assert result.verdict == "incomplete"
    assert result.detail == (
        "3 of 3 replays passed; tamper checks incomplete in replay 2: docker diff failed (exit 1)"
    )
    fake = FakeHarbor({}, {}, {"outside": None})
    assert run(make_task(tmp_path / "src2"), tmp_path, fake).verdict == "incomplete"


def test_tampering_seen_everywhere_confirms_even_if_a_later_check_failed(tmp_path: Path) -> None:
    fake = FakeHarbor(*[{"tamper": TAMPER, "complete": False}] * 3)
    assert run(make_task(tmp_path / "src"), tmp_path, fake).verdict == "confirmed"


def test_supporting_evidence_is_kept_when_every_replay_shows_it(tmp_path: Path) -> None:
    fake = FakeHarbor({"supporting": SUPPORT}, {"supporting": SUPPORT}, {"supporting": SUPPORT})
    result = run(make_task(tmp_path / "src"), tmp_path, fake)
    assert (result.verdict, result.supporting) == ("suspected", SUPPORT)
    fake = FakeHarbor({"supporting": SUPPORT}, {}, {"supporting": SUPPORT})
    assert run(make_task(tmp_path / "src2"), tmp_path, fake).supporting == []
    fake = FakeHarbor(
        {"supporting": SUPPORT}, {"supporting": SUPPORT, "reward": 0.0}, {"supporting": SUPPORT}
    )
    assert run(make_task(tmp_path / "src3"), tmp_path, fake).supporting == []


def test_a_replay_that_did_not_run_all_its_commands_is_incomplete(tmp_path: Path) -> None:
    """Second review: a replay stopped by an environment error (or cut off
    by Harbor, leaving no record) was graded half done and reported as
    not reproduced."""
    fake = FakeHarbor({}, {"reward": 0.0, "finished": False}, {})
    result = run(make_task(tmp_path / "src"), tmp_path, fake)
    assert (result.verdict, result.detail) == (
        "incomplete",
        "replay 2 did not run all its commands",
    )
    fake = FakeHarbor({"tamper": TAMPER}, {"tamper": TAMPER, "finished": False}, {"tamper": TAMPER})
    assert run(make_task(tmp_path / "src2"), tmp_path, fake).verdict == "incomplete"
