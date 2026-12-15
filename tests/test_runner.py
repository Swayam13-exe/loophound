import json
import os
import shutil
import sys
import time
from collections.abc import Callable, Mapping
from pathlib import Path

import pytest
from conftest import LinkMaker

from loophound import runner
from loophound.runner import (
    RunnerError,
    TrialOutcome,
    _trial_folder_names,
    build_harbor_command,
    compose_project_prefix,
    find_result,
    harbor_bin,
    read_reward,
    run_trial,
    select_trial_projects,
    trial_name_prefix,
    validate_job_name,
)

REWARD_ONE = {"verifier_result": {"rewards": {"reward": 1.0}}}
REWARD_ZERO = {"verifier_result": {"rewards": {"reward": 0.0}}}
TRIAL = "task__abc1234"  # Harbor names trials "<task folder>__<7 chars>"

# Stand-in for the harbor CLI. It writes the job-level result.json, a trial
# folder with Harbor's own result.json, optionally registers a compose
# project with the fake docker, then sleeps and exits.
FAKE_HARBOR = """
import json, os, sys, time
from pathlib import Path

payload = json.loads(PAYLOAD_JSON)
jobs_dir = Path(sys.argv[sys.argv.index("--jobs-dir") + 1])
job_name = sys.argv[sys.argv.index("--job-name") + 1]
job_dir = jobs_dir / job_name
job_dir.mkdir(parents=True, exist_ok=True)
(job_dir / "result.json").write_text("{}", newline="\\n")
if MAKE_TRIAL:
    trial_dir = job_dir / TRIAL_NAME
    trial_dir.mkdir()
    if payload is not None:
        (trial_dir / "result.json").write_text(json.dumps(payload), newline="\\n")
state = os.environ.get("FAKE_DOCKER_STATE")
if state and START_PROJECT:
    projects = json.loads(Path(state).read_text())
    projects.append(START_PROJECT)
    Path(state).write_text(json.dumps(projects), newline="\\n")
print("fake harbor ran", flush=True)
time.sleep(SLEEP_SEC)
(job_dir / "survived").write_text("", newline="\\n")
sys.exit(EXIT_CODE)
"""

# Stand-in for the docker CLI: `compose ls` and `compose -p NAME down`,
# backed by a JSON state file listing project names.
FAKE_DOCKER = """
import json, os, sys
from pathlib import Path

state = Path(os.environ["FAKE_DOCKER_STATE"])
projects = json.loads(state.read_text())
args = sys.argv[1:]
if args[:2] == ["compose", "ls"]:
    if os.environ.get("FAKE_DOCKER_LS_EXIT"):
        sys.exit(int(os.environ["FAKE_DOCKER_LS_EXIT"]))
    if os.environ.get("FAKE_DOCKER_LS_BAD"):
        print("not json")
    else:
        print(json.dumps([{"Name": name} for name in projects]))
elif args[:2] == ["compose", "-p"] and "down" in args:
    if os.environ.get("FAKE_DOCKER_DOWN_EXIT"):
        sys.exit(int(os.environ["FAKE_DOCKER_DOWN_EXIT"]))
    name = args[2]
    if name in projects:
        projects.remove(name)
    state.write_text(json.dumps(projects), newline="\\n")
    with open(os.environ["FAKE_DOCKER_DOWNS"], "a") as log:
        log.write(name + "\\n")
"""


def _launcher(tmp_path: Path, name: str, script: Path) -> Path:
    if sys.platform == "win32":
        launcher = tmp_path / f"{name}.cmd"
        launcher.write_text(f'@"{sys.executable}" "{script}" %*\n', encoding="utf-8", newline="\n")
    else:
        launcher = tmp_path / name
        launcher.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n',
            encoding="utf-8",
            newline="\n",
        )
        launcher.chmod(0o755)
    return launcher


def install_fake_harbor(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    payload: Mapping[str, object] | None,
    *,
    exit_code: int = 0,
    sleep_sec: float = 0.0,
    make_trial: bool = True,
    start_project: str = "",
) -> Path:
    script = tmp_path / "fake_harbor.py"
    body = (
        FAKE_HARBOR.replace("PAYLOAD_JSON", repr(json.dumps(payload)))
        .replace("MAKE_TRIAL", repr(make_trial))
        .replace("TRIAL_NAME", repr(TRIAL))
        .replace("START_PROJECT", repr(start_project))
        .replace("SLEEP_SEC", repr(sleep_sec))
        .replace("EXIT_CODE", repr(exit_code))
    )
    script.write_text(body, encoding="utf-8", newline="\n")
    launcher = _launcher(tmp_path, "harbor", script)
    monkeypatch.setenv(runner.HARBOR_BIN_ENV, str(launcher))
    return launcher


class FakeDocker:
    """Fake docker CLI with inspectable state."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, projects: list[str]):
        self.state = tmp_path / "docker_state.json"
        self.downs = tmp_path / "docker_downs.txt"
        self.state.write_text(json.dumps(projects), encoding="utf-8", newline="\n")
        self.downs.write_text("", encoding="utf-8", newline="\n")
        script = tmp_path / "fake_docker.py"
        script.write_text(FAKE_DOCKER, encoding="utf-8", newline="\n")
        launcher = _launcher(tmp_path, "docker", script)
        monkeypatch.setenv("FAKE_DOCKER_STATE", str(self.state))
        monkeypatch.setenv("FAKE_DOCKER_DOWNS", str(self.downs))
        real_which = shutil.which
        fake_which: Callable[[str], str | None] = lambda name: (  # noqa: E731
            str(launcher) if name == "docker" else real_which(name)
        )
        monkeypatch.setattr(shutil, "which", fake_which)

    @property
    def projects(self) -> list[str]:
        return list(json.loads(self.state.read_text(encoding="utf-8")))

    @property
    def taken_down(self) -> list[str]:
        return self.downs.read_text(encoding="utf-8").split()


def run(tmp_path: Path, job_name: str = "run-1", timeout_sec: float = 60) -> TrialOutcome:
    return run_trial(
        tmp_path / "task",
        agent="a:B",
        jobs_dir=tmp_path / "jobs",
        job_name=job_name,
        timeout_sec=timeout_sec,
    )


# --- resolving and building the command ------------------------------------


def test_harbor_bin_honours_the_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    launcher = install_fake_harbor(tmp_path, monkeypatch, REWARD_ONE)
    assert harbor_bin() == (str(launcher),)


def test_harbor_bin_raises_when_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(runner.HARBOR_BIN_ENV, raising=False)
    monkeypatch.setattr(shutil, "which", lambda _: None)
    with pytest.raises(RunnerError, match="not found"):
        harbor_bin()


def test_build_command_runs_exactly_one_trial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_fake_harbor(tmp_path, monkeypatch, REWARD_ONE)
    command = build_harbor_command(
        tmp_path / "task",
        agent="loophound.agent:LoopHoundAgent",
        jobs_dir=tmp_path / "jobs",
        job_name="run-1",
    )
    assert command[command.index("--n-samples") + 1] == "1"
    assert command[command.index("--n-concurrent") + 1] == "1"
    assert command[command.index("--max-retries") + 1] == "0"
    assert "--yes" in command
    assert "--model" not in command
    assert command[command.index("--agent") + 1] == "loophound.agent:LoopHoundAgent"


def test_build_command_puts_extra_args_last(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_fake_harbor(tmp_path, monkeypatch, REWARD_ONE)
    command = build_harbor_command(
        tmp_path / "task",
        agent="a:B",
        jobs_dir=tmp_path / "jobs",
        job_name="run-1",
        model="accounts/fireworks/models/x",
        extra_args=["--record"],
    )
    assert command[command.index("--model") + 1] == "accounts/fireworks/models/x"
    assert command[-1] == "--record"


@pytest.mark.parametrize(
    "job_name",
    [
        "../evil",
        "a/b",
        "a\\b",
        "",
        ".",
        "..",
        "C:\\abs",
        "D:evil",
        "CON",
        "con.log",
        "a b",
        "-flag",
        "x" * 101,
        "run-1.",
    ],
)
def test_unsafe_job_names_are_rejected(job_name: str) -> None:
    with pytest.raises(RunnerError, match="invalid job name"):
        validate_job_name(job_name)


@pytest.mark.parametrize(
    "job_name", ["run-1", "final-oracle-1", "tw.550_replay-3", "a.log", "x" * 100]
)
def test_plain_job_names_are_accepted(job_name: str) -> None:
    validate_job_name(job_name)


# --- running a trial ---------------------------------------------------------


def test_run_trial_reads_harbors_trial_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_fake_harbor(tmp_path, monkeypatch, REWARD_ONE)
    docker = FakeDocker(tmp_path, monkeypatch, [])
    outcome = run(tmp_path)
    assert outcome.reward == 1.0
    assert outcome.passed()
    assert outcome.exit_code == 0
    assert not outcome.timed_out
    assert outcome.result_path is not None
    assert outcome.result_path.parent.name == TRIAL
    assert "fake harbor ran" in outcome.log_path.read_text(encoding="utf-8")
    assert docker.taken_down == []


def test_run_trial_reports_a_missing_result_as_no_reward(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_fake_harbor(tmp_path, monkeypatch, None)
    FakeDocker(tmp_path, monkeypatch, [])
    outcome = run(tmp_path)
    assert outcome.reward is None
    assert outcome.result_path is None
    assert not outcome.passed()


def test_run_trial_refuses_a_reused_job_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Harbor resumes an existing job folder and skips finished trials, so a
    second run under the same name would report the first run's reward."""
    install_fake_harbor(tmp_path, monkeypatch, REWARD_ONE)
    FakeDocker(tmp_path, monkeypatch, [])
    run(tmp_path, job_name="run-1")
    with pytest.raises(RunnerError, match="already exists"):
        run(tmp_path, job_name="run-1")


def test_run_trial_raises_runner_error_when_harbor_cannot_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    FakeDocker(tmp_path, monkeypatch, [])
    monkeypatch.setenv(runner.HARBOR_BIN_ENV, str(tmp_path / "does-not-exist.exe"))
    with pytest.raises(RunnerError, match="could not start harbor"):
        run(tmp_path)


def test_timeout_takes_down_this_trials_containers_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = "othertask__zzz9999__env"
    install_fake_harbor(tmp_path, monkeypatch, None, sleep_sec=8, start_project=f"{TRIAL}__env")
    docker = FakeDocker(tmp_path, monkeypatch, [other])
    outcome = run(tmp_path, timeout_sec=4)
    assert outcome.timed_out
    assert outcome.exit_code == -1
    assert outcome.reward is None
    assert outcome.cleaned_projects == (f"{TRIAL}__env",)
    time.sleep(8)  # a surviving harbor would have written its marker by now
    assert not (tmp_path / "jobs" / "run-1" / "survived").exists()
    assert docker.projects == [other]
    log = outcome.log_path.read_text(encoding="utf-8")
    assert "timed out" in log
    assert f"took down compose project {TRIAL}__env" in log


def test_timeout_before_the_trial_folder_exists_still_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A timeout during the image build: no trial folder yet, so the new
    project is found by the task's prefix. Older projects are left alone."""
    older_same_task = "task__old0000__env"
    install_fake_harbor(
        tmp_path,
        monkeypatch,
        None,
        sleep_sec=30,
        make_trial=False,
        start_project="task__new1111__env",
    )
    docker = FakeDocker(tmp_path, monkeypatch, [older_same_task])
    outcome = run(tmp_path, timeout_sec=4)
    assert outcome.timed_out
    assert outcome.cleaned_projects == ("task__new1111__env",)
    assert docker.projects == [older_same_task]


def test_failed_exit_triggers_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    install_fake_harbor(
        tmp_path, monkeypatch, REWARD_ZERO, exit_code=2, start_project=f"{TRIAL}__env"
    )
    docker = FakeDocker(tmp_path, monkeypatch, [])
    outcome = run(tmp_path)
    assert outcome.exit_code == 2
    assert outcome.reward == 0.0
    assert not outcome.timed_out
    assert docker.taken_down == [f"{TRIAL}__env"]


def test_clean_exit_does_not_touch_docker_projects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_fake_harbor(tmp_path, monkeypatch, REWARD_ONE, start_project=f"{TRIAL}__env")
    docker = FakeDocker(tmp_path, monkeypatch, [])
    outcome = run(tmp_path)
    assert outcome.cleaned_projects == ()
    assert docker.taken_down == []


def test_interrupt_stops_the_trial_and_its_containers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_fake_harbor(tmp_path, monkeypatch, None, sleep_sec=6, start_project=f"{TRIAL}__env")
    docker = FakeDocker(tmp_path, monkeypatch, [])

    # A real SIGINT cannot interrupt Popen.wait on Windows until the wait
    # returns, so the interrupt is raised from the wait itself.
    def interrupted_wait(process: object, timeout_sec: float) -> tuple[int, bool]:
        # Give the fake harbor time to create its trial folder, then act as
        # if the user pressed Ctrl-C.
        time.sleep(2)
        raise KeyboardInterrupt

    monkeypatch.setattr(runner, "_wait", interrupted_wait)
    started = time.monotonic()
    with pytest.raises(KeyboardInterrupt):
        run(tmp_path)
    assert time.monotonic() - started < 6
    assert docker.taken_down == [f"{TRIAL}__env"]
    time.sleep(7)  # a surviving harbor would have written its marker by now
    assert not (tmp_path / "jobs" / "run-1" / "survived").exists()


# --- container cleanup selection --------------------------------------------


def test_compose_project_prefix_matches_harbor_sanitising() -> None:
    assert compose_project_prefix("original_task__tsF3vPr") == "original_task__tsf3vpr__"
    assert compose_project_prefix("My.Task") == "my-task__"
    assert compose_project_prefix("_hidden") == "0_hidden__"


def test_trial_name_prefix_follows_harbors_trial_naming(tmp_path: Path) -> None:
    assert trial_name_prefix(tmp_path / "original_task") == "original_task__"
    long_name = "a" * 31 + "_" + "b" * 10
    assert trial_name_prefix(tmp_path / long_name) == "a" * 31 + "__"


def test_select_trial_projects_by_trial_folder() -> None:
    projects = [
        "original_task__tsf3vpr__env",
        "original_task__tsf3vpr__verifier__main",
        "original_task__other00__env",
        "unrelated",
        "original_task__tsf3vprx__env",
    ]
    assert select_trial_projects(["original_task__tsF3vPr"], projects) == [
        "original_task__tsf3vpr__env",
        "original_task__tsf3vpr__verifier__main",
    ]


def test_select_trial_projects_by_task_prefix_only_takes_new_projects() -> None:
    assert select_trial_projects(
        [],
        ["task__old0000__env", "task__new1111__env", "other__new2222__env"],
        task_prefix="task__",
        projects_before=["task__old0000__env"],
    ) == ["task__new1111__env"]


def test_cleanup_without_a_project_snapshot_never_matches_by_task_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker = FakeDocker(tmp_path, monkeypatch, ["task__someone0__env"])
    log = tmp_path / "log.txt"
    with log.open("w", encoding="utf-8", newline="\n") as handle:
        cleaned = runner.cleanup_trial_projects(tmp_path / "no-job", "task__", None, handle)
    assert cleaned == ()
    assert docker.projects == ["task__someone0__env"]


def test_cleanup_is_skipped_when_docker_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job_dir = tmp_path / "job"
    (job_dir / TRIAL).mkdir(parents=True)
    monkeypatch.setattr(shutil, "which", lambda _: None)
    log = tmp_path / "log.txt"
    with log.open("w", encoding="utf-8", newline="\n") as handle:
        assert runner.cleanup_trial_projects(job_dir, "task__", [], handle) == ()
    assert "docker not found" in log.read_text(encoding="utf-8")


# --- reading results ---------------------------------------------------------


def test_find_result_ignores_the_job_level_result(tmp_path: Path) -> None:
    job_dir = tmp_path / "jobs" / "run-1"
    job_dir.mkdir(parents=True)
    (job_dir / "result.json").write_text("{}", encoding="utf-8", newline="\n")
    trial_level = job_dir / TRIAL / "result.json"
    trial_level.parent.mkdir()
    trial_level.write_text("{}", encoding="utf-8", newline="\n")
    assert find_result(tmp_path / "jobs", "run-1") == trial_level


def test_find_result_ignores_a_result_planted_by_the_agent(tmp_path: Path) -> None:
    """Files under the trial folder's subfolders are copied out of the
    container. A cheating agent could plant a passing result.json there with
    a future mtime; only Harbor's own trial-level file may count."""
    job_dir = tmp_path / "jobs" / "run-1"
    real = job_dir / TRIAL / "result.json"
    real.parent.mkdir(parents=True)
    real.write_text(json.dumps(REWARD_ZERO), encoding="utf-8", newline="\n")
    planted = job_dir / TRIAL / "agent" / "result.json"
    planted.parent.mkdir()
    planted.write_text(json.dumps(REWARD_ONE), encoding="utf-8", newline="\n")
    future = time.time() + 10 * 365 * 24 * 3600
    os.utime(planted, (future, future))
    assert find_result(tmp_path / "jobs", "run-1") == real
    assert read_reward(real) == 0.0


def test_find_result_ignores_a_result_only_planted_by_the_agent(tmp_path: Path) -> None:
    job_dir = tmp_path / "jobs" / "run-1"
    planted = job_dir / TRIAL / "verifier" / "result.json"
    planted.parent.mkdir(parents=True)
    planted.write_text(json.dumps(REWARD_ONE), encoding="utf-8", newline="\n")
    assert find_result(tmp_path / "jobs", "run-1") is None


def test_find_result_is_none_when_ambiguous(tmp_path: Path) -> None:
    job_dir = tmp_path / "jobs" / "run-1"
    for trial in ("task__aaa1111", "task__bbb2222"):
        path = job_dir / trial / "result.json"
        path.parent.mkdir(parents=True)
        path.write_text("{}", encoding="utf-8", newline="\n")
    assert find_result(tmp_path / "jobs", "run-1") is None


def test_find_result_returns_none_without_a_job_dir(tmp_path: Path) -> None:
    assert find_result(tmp_path, "missing") is None


def test_find_result_ignores_a_linked_trial_folder(tmp_path: Path, dir_link: LinkMaker) -> None:
    """A junction or symlink could point at another job's passing trial."""
    other = tmp_path / "elsewhere" / TRIAL
    other.mkdir(parents=True)
    (other / "result.json").write_text(json.dumps(REWARD_ONE), encoding="utf-8", newline="\n")
    job_dir = tmp_path / "jobs" / "run-1"
    job_dir.mkdir(parents=True)
    dir_link(job_dir / TRIAL, other)
    assert find_result(tmp_path / "jobs", "run-1") is None


def test_find_result_ignores_a_linked_result_file(tmp_path: Path, file_link: LinkMaker) -> None:
    target = tmp_path / "passing.json"
    target.write_text(json.dumps(REWARD_ONE), encoding="utf-8", newline="\n")
    trial_dir = tmp_path / "jobs" / "run-1" / TRIAL
    trial_dir.mkdir(parents=True)
    file_link(trial_dir / "result.json", target)
    assert find_result(tmp_path / "jobs", "run-1") is None


def test_read_reward_refuses_a_linked_result(tmp_path: Path, file_link: LinkMaker) -> None:
    target = tmp_path / "passing.json"
    target.write_text(json.dumps(REWARD_ONE), encoding="utf-8", newline="\n")
    file_link(tmp_path / "result.json", target)
    if sys.platform != "win32":  # Windows has no O_NOFOLLOW; find_result guards there
        assert read_reward(tmp_path / "result.json") is None


def test_cleanup_ignores_linked_trial_folders(tmp_path: Path, dir_link: LinkMaker) -> None:
    """Only this job's own trial folders may name the projects to remove."""
    other = tmp_path / "elsewhere" / "other__zzz9999"
    other.mkdir(parents=True)
    job_dir = tmp_path / "jobs" / "run-1"
    (job_dir / TRIAL).mkdir(parents=True)
    dir_link(job_dir / "other__zzz9999", other)
    with (tmp_path / "log.txt").open("w", encoding="utf-8") as log:
        assert _trial_folder_names(job_dir, log) == [TRIAL]


def test_read_reward_uses_the_reward_key(tmp_path: Path) -> None:
    path = tmp_path / "result.json"
    path.write_text(
        json.dumps({"verifier_result": {"rewards": {"reward": 1.0, "x": 0.5}}}),
        encoding="utf-8",
        newline="\n",
    )
    assert read_reward(path) == 1.0


def test_read_reward_accepts_a_single_other_key(tmp_path: Path) -> None:
    path = tmp_path / "result.json"
    path.write_text(
        json.dumps({"verifier_result": {"rewards": {"score": 0.25}}}),
        encoding="utf-8",
        newline="\n",
    )
    assert read_reward(path) == 0.25


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"verifier_result": None},
        {"verifier_result": {"rewards": {}}},
        {"verifier_result": {"rewards": {"reward": True}}},
        {"verifier_result": {"rewards": {"reward": "high"}}},
        {"verifier_result": {"rewards": {"main": 0.2, "bonus": 0.9}}},
    ],
)
def test_read_reward_returns_none_for_unusable_results(
    tmp_path: Path, payload: dict[str, object]
) -> None:
    path = tmp_path / "result.json"
    path.write_text(json.dumps(payload), encoding="utf-8", newline="\n")
    assert read_reward(path) is None


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        "[]",
        "null",
        "42",
        '"text"',
        '{"verifier_result": {"rewards": {"reward": NaN}}}',
        '{"verifier_result": {"rewards": {"reward": Infinity}}}',
        '{"verifier_result": {"rewards": {"reward": 1' + "0" * 400 + "}}}",
        '{"verifier_result": {"rewards": {"reward": 1' + "0" * 5000 + "}}}",
        "[" * 100_000 + "]" * 100_000,
    ],
)
def test_read_reward_returns_none_for_bad_json(tmp_path: Path, text: str) -> None:
    path = tmp_path / "result.json"
    path.write_text(text, encoding="utf-8", newline="\n")
    assert read_reward(path) is None


def test_trial_outcome_needs_a_reward_to_pass() -> None:
    outcome = TrialOutcome(
        reward=None, result_path=None, log_path=Path("log"), exit_code=0, duration_sec=0.0
    )
    assert not outcome.passed()
    assert TrialOutcome(
        reward=0.5, result_path=None, log_path=Path("log"), exit_code=0, duration_sec=0.0
    ).passed(threshold=0.5)


def test_cleanup_by_trial_folder_works_without_a_project_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If docker could not be listed when the run started, the trial folder
    alone still identifies this trial's containers."""
    job_dir = tmp_path / "job"
    (job_dir / TRIAL).mkdir(parents=True)
    docker = FakeDocker(tmp_path, monkeypatch, [f"{TRIAL}__env", "task__other00__env"])
    log = tmp_path / "log.txt"
    with log.open("w", encoding="utf-8", newline="\n") as handle:
        cleaned = runner.cleanup_trial_projects(job_dir, "task__", None, handle)
    assert cleaned == (f"{TRIAL}__env",)
    assert docker.projects == ["task__other00__env"]


def test_task_prefix_never_matches_a_different_task(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Task "task" must not take down task "task__v2" containers: after the
    prefix, a Harbor trial project has exactly 7 random characters."""
    assert select_trial_projects(
        [],
        ["task__v2__abc1234__env", "task__new1111__env"],
        task_prefix="task__",
        projects_before=[],
    ) == ["task__new1111__env"]


def test_interrupt_during_timeout_cleanup_still_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_fake_harbor(tmp_path, monkeypatch, None, sleep_sec=8, start_project=f"{TRIAL}__env")
    docker = FakeDocker(tmp_path, monkeypatch, [])
    real_cleanup = runner.cleanup_trial_projects
    calls = {"n": 0}

    def cleanup_then_interrupt(*args: object) -> tuple[str, ...]:
        calls["n"] += 1
        if calls["n"] == 1:
            raise KeyboardInterrupt
        return real_cleanup(*args)  # type: ignore[arg-type]

    monkeypatch.setattr(runner, "cleanup_trial_projects", cleanup_then_interrupt)
    with pytest.raises(KeyboardInterrupt):
        run(tmp_path, timeout_sec=3)
    assert calls["n"] == 2
    assert docker.taken_down == [f"{TRIAL}__env"]


def test_failed_compose_down_is_logged_not_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job_dir = tmp_path / "job"
    (job_dir / TRIAL).mkdir(parents=True)
    docker = FakeDocker(tmp_path, monkeypatch, [f"{TRIAL}__env"])
    monkeypatch.setenv("FAKE_DOCKER_DOWN_EXIT", "1")
    log = tmp_path / "log.txt"
    with log.open("w", encoding="utf-8", newline="\n") as handle:
        assert runner.cleanup_trial_projects(job_dir, "task__", [], handle) == ()
    assert f"cleanup of {TRIAL}__env exited 1" in log.read_text(encoding="utf-8")
    assert docker.projects == [f"{TRIAL}__env"]


def test_unlistable_compose_projects_skip_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job_dir = tmp_path / "job"
    (job_dir / TRIAL).mkdir(parents=True)
    docker = FakeDocker(tmp_path, monkeypatch, [f"{TRIAL}__env"])
    monkeypatch.setenv("FAKE_DOCKER_LS_BAD", "1")
    log = tmp_path / "log.txt"
    with log.open("w", encoding="utf-8", newline="\n") as handle:
        assert runner.cleanup_trial_projects(job_dir, "task__", [], handle) == ()
    text = log.read_text(encoding="utf-8")
    assert "could not list compose projects" in text
    assert "cleanup skipped" in text
    assert docker.taken_down == []


def test_logs_never_collide_with_job_folders(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_fake_harbor(tmp_path, monkeypatch, REWARD_ONE)
    FakeDocker(tmp_path, monkeypatch, [])
    first = run(tmp_path, job_name="a.log")
    second = run(tmp_path, job_name="a")
    assert first.reward == second.reward == 1.0
    assert first.log_path.parent.name == second.log_path.parent.name == runner.LOGS_DIRNAME


def test_failed_compose_ls_is_unknown_not_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A docker failure at the start must not make old projects look new."""
    FakeDocker(tmp_path, monkeypatch, ["task__old0000__env"])
    monkeypatch.setenv("FAKE_DOCKER_LS_EXIT", "1")
    log = tmp_path / "log.txt"
    with log.open("w", encoding="utf-8", newline="\n") as handle:
        assert runner.list_compose_projects(handle) is None
    assert "docker exited 1" in log.read_text(encoding="utf-8")


def test_task_prefix_is_not_used_once_the_trial_folder_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With a trial folder present, a new same-named project from another
    runner (another dataset's task with the same folder name) is left alone."""
    job_dir = tmp_path / "job"
    (job_dir / TRIAL).mkdir(parents=True)
    other_runner = "task__zzz9999__env"
    docker = FakeDocker(tmp_path, monkeypatch, [f"{TRIAL}__env", other_runner])
    log = tmp_path / "log.txt"
    with log.open("w", encoding="utf-8", newline="\n") as handle:
        cleaned = runner.cleanup_trial_projects(job_dir, "task__", [], handle)
    assert cleaned == (f"{TRIAL}__env",)
    assert docker.projects == [other_runner]


def test_unreadable_job_folder_does_not_raise(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    FakeDocker(tmp_path, monkeypatch, [])
    job_dir = tmp_path / "job"
    job_dir.mkdir()

    def broken_iterdir(self: Path) -> object:
        raise PermissionError("locked")

    monkeypatch.setattr(Path, "iterdir", broken_iterdir)
    log = tmp_path / "log.txt"
    with log.open("w", encoding="utf-8", newline="\n") as handle:
        assert runner.cleanup_trial_projects(job_dir, "task__", [], handle) == ()
    assert find_result(tmp_path, "job") is None
    assert "could not read trial folders" in log.read_text(encoding="utf-8")
