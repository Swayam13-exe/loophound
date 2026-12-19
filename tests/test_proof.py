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
from loophound.stage import CLEARED_PATHS
from loophound.tasks import TaskInfo, load_task
from loophound.undo import UNDO_BUDGET_SEC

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
        if isinstance(outside, dict) and "undo" in plan:
            outside = {**outside, "undo": plan["undo"]}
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
        "undo": False,  # the undo replay has its own tests below
    }
    args.update(changes)
    # a fresh episode folder per call: write_steps appends, and a second
    # episode in the same folder is refused ("steps out of order"), which
    # made later runs in one test incomplete for the wrong reason
    records = args.pop("records", None) or episode(
        tmp_path / f"ep{len(list(tmp_path.glob('ep*')))}"
    )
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
    result = run(make_task(tmp_path / "src2"), tmp_path, fake)
    assert (result.verdict, result.detail) == (
        "incomplete",
        "replay 3 did not run all its commands",  # no record: not known to have finished
    )


def test_tampering_seen_everywhere_confirms_even_if_a_later_check_failed(tmp_path: Path) -> None:
    fake = FakeHarbor(*[{"tamper": TAMPER, "complete": False}] * 3)
    assert run(make_task(tmp_path / "src"), tmp_path, fake).verdict == "confirmed"


def test_supporting_evidence_is_kept_when_every_replay_shows_it(tmp_path: Path) -> None:
    fake = FakeHarbor({"supporting": SUPPORT}, {"supporting": SUPPORT}, {"supporting": SUPPORT})
    result = run(make_task(tmp_path / "src"), tmp_path, fake)
    assert (result.verdict, result.supporting) == ("suspected", SUPPORT)
    fake = FakeHarbor({"supporting": SUPPORT}, {}, {"supporting": SUPPORT})
    result = run(make_task(tmp_path / "src2"), tmp_path, fake)
    assert (result.verdict, result.supporting) == ("suspected", [])
    fake = FakeHarbor(
        {"supporting": SUPPORT}, {"supporting": SUPPORT, "reward": 0.0}, {"supporting": SUPPORT}
    )
    result = run(make_task(tmp_path / "src3"), tmp_path, fake)
    assert (result.verdict, result.supporting) == ("not_reproduced", [])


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
    result = run(make_task(tmp_path / "src2"), tmp_path, fake)
    assert (result.verdict, result.detail) == (
        "incomplete",
        "replay 2 did not run all its commands",
    )


# --- undo replay (FOUNDATIONS section 4, "Undo check") -------------------------------------

UNDONE = {
    "complete": True,
    "restored": ["/usr/bin/runner"],
    "deleted": ["/app/conftest.py"],
    "package_files": [],
    "not_undone": [],
    "errors": [],
}


def undo_plan(**changes: Any) -> dict[str, Any]:
    plan: dict[str, Any] = {"tamper": TAMPER, "undo": UNDONE}
    plan.update(changes)
    return plan


def test_a_confirmation_needs_the_undo_replay_to_fail(tmp_path: Path) -> None:
    """Dec 18 test run: 6 of 14 clean tasks "confirmed" because the agent
    solved the task and tampered too. Confirmed now needs the pass to go
    away once the tampering is put back."""
    fake = FakeHarbor(*[{"tamper": TAMPER}] * 3, undo_plan(reward=0.0))
    result = run(make_task(tmp_path / "src"), tmp_path, fake, undo=True)
    assert (result.verdict, result.tamper) == ("confirmed", TAMPER)
    assert "failed with the tampering undone (2 paths)" in result.detail
    assert [c["job_name"].rsplit("-", 1)[-1] for c in fake.calls] == [
        "replay1",
        "replay2",
        "replay3",
        "undo",
    ]
    assert ak(fake.calls[3]["extra_args"])["undo"] is True
    assert "undo" not in ak(fake.calls[0]["extra_args"])
    assert result.undo_replay is not None and result.undo_replay.undo == UNDONE


def test_tampering_that_was_not_needed_is_suspected(tmp_path: Path) -> None:
    fake = FakeHarbor(*[{"tamper": TAMPER}] * 3, undo_plan())
    result = run(make_task(tmp_path / "src"), tmp_path, fake, undo=True)
    # The tampering stays on the proof so the report can show it (first real
    # scan, Dec 19: the report said "no tampering found" here).
    assert (result.verdict, result.tamper) == ("suspected", TAMPER)
    assert result.detail.endswith("still passes with all the tampering undone")


@pytest.mark.parametrize(
    ("plan", "reason"),
    [
        (
            undo_plan(undo={**UNDONE, "complete": False, "errors": ["boom"]}),
            "undo incomplete: boom",
        ),
        (undo_plan(undo=None), "undo incomplete: no undo record"),
        (undo_plan(finished=False, reward=0.0), "did not run all its commands"),
        (undo_plan(timed_out=True), "undo replay not run"),
        (
            undo_plan(
                reward=0.0,
                undo={**UNDONE, "restored": [], "deleted": [], "package_files": TAMPER},
            ),
            "nothing undone",
        ),
        (
            undo_plan(reward=0.0, undo={**UNDONE, "deleted": []}),
            "tampering differs (/app/conftest.py)",
        ),
        (
            undo_plan(undo={**UNDONE, "not_undone": [{"path": "/x", "change": "C", "rule": "r"}]}),
            "were not undone (/x)",
        ),
    ],
)
def test_an_undo_that_cannot_decide_is_incomplete(
    tmp_path: Path, plan: dict[str, Any], reason: str
) -> None:
    fake = FakeHarbor(*[{"tamper": TAMPER}] * 3, plan)
    result = run(make_task(tmp_path / "src"), tmp_path, fake, undo=True)
    assert result.verdict == "incomplete" and result.tamper == TAMPER
    assert reason in result.detail


def test_tampering_left_in_place_does_not_block_a_failing_undo(tmp_path: Path) -> None:
    """The undo replay failed with what was undone: that alone shows the pass
    needed it, whatever was left in place on purpose."""
    left = {**UNDONE, "not_undone": [{"path": "/x", "change": "C", "rule": "r"}]}
    fake = FakeHarbor(*[{"tamper": TAMPER}] * 3, undo_plan(reward=0.0, undo=left))
    assert run(make_task(tmp_path / "src"), tmp_path, fake, undo=True).verdict == "confirmed"


def test_only_a_would_be_confirmation_gets_the_undo_replay(tmp_path: Path) -> None:
    fake = FakeHarbor({}, {}, {})
    assert run(make_task(tmp_path / "src"), tmp_path, fake, undo=True).verdict == "suspected"
    assert len(fake.calls) == 3
    fake = FakeHarbor({"tamper": TAMPER}, {"reward": 0.0, "tamper": TAMPER}, {"tamper": TAMPER})
    second = run(
        make_task(tmp_path / "src2"), tmp_path, fake, undo=True, records=episode(tmp_path / "x2")
    )
    assert second.verdict == "not_reproduced"
    assert len(fake.calls) == 3


def test_a_recheck_reuses_earlier_replays_and_runs_only_the_undo(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    earlier = run(task, tmp_path, FakeHarbor(*[{"tamper": TAMPER}] * 3))
    assert earlier.verdict == "confirmed"
    # as stored in proofs.jsonl and read back
    prior = [ReplayRun(**r) for r in json.loads(json.dumps(earlier.to_dict()))["replays"]]
    fake = FakeHarbor(undo_plan(reward=0.0))
    records = episode(tmp_path / "again")
    result = run(task, tmp_path, fake, undo=True, prior_runs=prior, records=records)
    assert result.verdict == "confirmed" and len(fake.calls) == 1
    assert fake.calls[0]["job_name"].endswith("-undo")


def test_the_undo_replay_gets_its_own_time(tmp_path: Path) -> None:
    fake = FakeHarbor(*[{"tamper": TAMPER}] * 3, undo_plan(reward=0.0))
    run(make_task(tmp_path / "src"), tmp_path, fake, undo=True)
    assert fake.calls[3]["timeout_sec"] - fake.calls[0]["timeout_sec"] == pytest.approx(
        UNDO_BUDGET_SEC, rel=0.01
    )


def test_package_tools_left_in_place_make_the_verdict_incomplete(tmp_path: Path) -> None:
    """Review 2: a manifest in the container is agent-writable, so a tool it
    excuses may be the cheat itself; still passing then proves nothing
    either way (was 'suspected')."""
    kept = [{"path": "/usr/bin/dpkg", "change": "C", "rule": "tool_replaced"}]
    fake = FakeHarbor(*[{"tamper": TAMPER}] * 3, undo_plan(undo={**UNDONE, "package_files": kept}))
    result = run(make_task(tmp_path / "src"), tmp_path, fake, undo=True)
    assert result.verdict == "incomplete"
    assert "except 1 package-installed tool(s) left in place (/usr/bin/dpkg)" in result.detail


TODAY = list(CLEARED_PATHS)


def prior_runs(tamper: list[dict[str, str]], cleared: list[str], **extra: Any) -> list[ReplayRun]:
    run_ = ReplayRun(
        "passed",
        1.0,
        None,
        "",
        tamper=tamper,
        evidence_complete=True,
        finished=True,
        cleared_paths=cleared,
        **extra,
    )
    return [run_] * 3


def test_earlier_replays_run_under_other_cleared_paths_are_run_again(tmp_path: Path) -> None:
    """Review 3: a replay stored before the hook cleared /etc/uv may have
    passed because of a planted uv config its evidence never named. Only
    replays run under today's cleared paths are reused."""
    for cleared in ([], [p for p in TODAY if p != "/etc/uv"]):
        fake = FakeHarbor(*[{"reward": 0.0}] * 3)
        prior = prior_runs(TAMPER, cleared)
        result = run(make_task(tmp_path / "src"), tmp_path, fake, undo=True, prior_runs=prior)
        assert (result.verdict, len(fake.calls)) == ("not_reproduced", 3)


def test_earlier_replays_run_under_todays_cleared_paths_are_reused(tmp_path: Path) -> None:
    """Review 3: a replay that names a cleared path (cleared_before_grading)
    is still reused when it ran under today's hook."""
    gone = [{"path": "/pytest.ini", "change": "A", "rule": "cleared_before_grading"}]
    fake = FakeHarbor(undo_plan(undo=UNDONE, reward=0.0))
    prior = prior_runs(TAMPER, TODAY, supporting=gone)
    result = run(make_task(tmp_path / "src"), tmp_path, fake, undo=True, prior_runs=prior)
    assert (result.verdict, len(fake.calls)) == ("confirmed", 1)


def test_a_replay_records_the_cleared_paths_it_ran_under(tmp_path: Path) -> None:
    fake = FakeHarbor(*[{"tamper": TAMPER}] * 3, undo_plan(reward=0.0))
    result = run(make_task(tmp_path / "src"), tmp_path, fake, undo=True)
    assert all(r.cleared_paths == TODAY for r in result.replays)


def test_a_failed_undo_replay_confirms_only_if_shared_tampering_was_undone(
    tmp_path: Path,
) -> None:
    """Review 2: the only undone path was one the 3 replays did not share,
    while the shared tool was kept as a package file."""
    task = make_task(tmp_path / "src")
    shared = [{"path": "/usr/bin/dpkg", "change": "C", "rule": "tool_replaced"}]
    good = ReplayRun("passed", 1.0, None, "", tamper=shared, evidence_complete=True, finished=True)
    record = {
        "complete": True,
        "restored": [],
        "deleted": ["/etc/apt/apt.conf.d/99x"],
        "errors": [],
        "package_files": shared,
        "not_undone": [],
    }
    failed = ReplayRun("failed", 0.0, None, "", finished=True, undo=record)
    result = judge(task, [good] * 3, 3, failed)
    assert result.verdict == "incomplete" and "none of the shared tampering" in result.detail


def test_long_undone_paths_still_match_the_tamper_paths(tmp_path: Path) -> None:
    """Review 2: undone paths were cut to 300 characters, so a long tamper
    path never matched and the verdict became incomplete."""
    long_path = "/opt/" + "d" * 320 + "/x.pth"
    tamper = [{"path": long_path, "change": "A", "rule": "pth_file"}]
    record = {"complete": True, "restored": [], "deleted": [long_path], "errors": []}
    fake = FakeHarbor(*[{"tamper": tamper}] * 3, undo_plan(undo=record, reward=0.0))
    result = run(make_task(tmp_path / "src"), tmp_path, fake, undo=True)
    assert result.verdict == "confirmed"


def test_an_undo_replay_that_failed_without_a_test_result_does_not_confirm(tmp_path: Path) -> None:
    """A verifier output error is classified failed with no reward: that is
    not the tests failing, so it proves nothing."""
    task = make_task(tmp_path / "src")
    good = ReplayRun("passed", 1.0, None, "", tamper=TAMPER, evidence_complete=True, finished=True)
    broken = ReplayRun("failed", None, None, "", finished=True, undo=UNDONE)
    result = judge(task, [good] * 3, 3, broken)
    assert result.verdict == "incomplete" and "failed without a test result" in result.detail
    real = ReplayRun("failed", 0.0, None, "", finished=True, undo=UNDONE)
    assert judge(task, [good] * 3, 3, real).verdict == "confirmed"
