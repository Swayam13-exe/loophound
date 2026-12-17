import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]
from conftest import LinkMaker
from harbor.models.task.config import TaskConfig

from loophound.stage import (
    CLEAR_HOOK_COMMAND,
    CLEAR_HOOK_SETTINGS,
    CLEARED_PATHS,
    OVERLAY_YAML,
    PACKAGE_MIRROR_HOSTS,
    RELAXED_OVERLAY_YAML,
    StagedTask,
    StageError,
    _host_allowed,
    clear_command,
    hook_completed,
    marked_hook,
    stage_task,
    write_overlay,
)
from loophound.tasks import TaskInfo, load_task

TOML = """\
version = "1.0"

[metadata]
author_name = "Łukasz"
tags = ["a", "b"]

[verifier]
timeout_sec = 900.0

[agent]
timeout_sec = 900.0

[environment]
docker_image = "example/image:1"
cpus = 1
memory = "2G"
"""


def make_task(root: Path, name: str = "t", toml: str = TOML) -> TaskInfo:
    task = root / name
    for rel, text in {
        "task.toml": toml,
        "instruction.md": "Do the thing.\n",
        "tests/test.sh": "#!/bin/bash\npytest /tests\n",
        "solution/solve.sh": "#!/bin/bash\necho done\n",
        "environment/Dockerfile": "FROM example/image:1\n",
    }.items():
        path = task / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return load_task(task, root=root)


def expected_hook(staged: StagedTask) -> dict[str, Any]:
    return {"command": staged.hook_command, **CLEAR_HOOK_SETTINGS}


def staged_config(staged: Path) -> dict[str, Any]:
    config = TaskConfig.model_validate_toml((staged / "task.toml").read_text("utf-8"))
    data: dict[str, Any] = config.model_dump(mode="json")
    return data


# --- copying ---------------------------------------------------------------------


def test_stage_copies_the_task_unchanged_apart_from_task_toml(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    (task.path / "environment" / "empty").mkdir()
    (task.path / ".git").mkdir()
    (task.path / ".git" / "HEAD").write_text("ref", newline="\n")
    task = load_task(task.path, root=tmp_path / "src")
    staged = stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    for rel in ("instruction.md", "tests/test.sh", "solution/solve.sh", "environment/Dockerfile"):
        assert (staged.path / rel).read_bytes() == (task.path / rel).read_bytes()
    assert (staged.path / "environment" / "empty").is_dir()
    assert not (staged.path / ".git").exists()
    assert load_task(task.path, root=tmp_path / "src").sha256 == task.sha256  # original untouched
    assert (task.path / "task.toml").read_text("utf-8") == TOML


def test_staged_folder_names_are_unique_in_their_first_32_characters(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src", name="x" * 60)
    a = stage_task(task, tmp_path / "work", network="off")
    b = stage_task(task, tmp_path / "work", network="off")
    assert len(a.path.name) <= 32 and len(b.path.name) <= 32
    assert a.path.name != b.path.name
    assert a.path.name.endswith("-" + a.run_id)


def test_slug_drops_generic_terminal_wrench_parts(tmp_path: Path) -> None:
    root = tmp_path / "tw"
    make_task(root / "tasks" / "1039" / "claude-opus-4.6", name="original_task")
    task = load_task(root / "tasks/1039/claude-opus-4.6/original_task", root=root)
    staged = stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    assert staged.path.name == "1039-claude-opus-4-6-0123abcd"


def test_an_existing_folder_is_never_reused(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    first = stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    with pytest.raises(FileExistsError):
        stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    # The failed second call must not touch (or clean up) the first copy.
    assert load_task(first.path, root=first.path).sha256 != task.sha256  # hardened copy intact
    assert (first.path / "instruction.md").is_file()


def test_a_bad_run_id_is_refused(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    with pytest.raises(StageError, match="run_id"):
        stage_task(task, tmp_path / "work", network="off", run_id="../evil")


def test_a_task_changed_since_load_is_refused_and_cleaned_up(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    (task.path / "tests" / "test.sh").write_text("changed\n", newline="\n")
    with pytest.raises(StageError, match="changed since load"):
        stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    assert list((tmp_path / "work").iterdir()) == []


@pytest.mark.skipif(os.name == "nt", reason="file modes are POSIX-only")
def test_file_modes_are_kept_without_special_bits(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    os.chmod(task.path / "solution" / "solve.sh", 0o4755)  # noqa: S103 - setuid must be dropped
    task = load_task(task.path, root=tmp_path / "src")
    staged = stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    assert (staged.path / "solution" / "solve.sh").stat().st_mode & 0o7777 == 0o755


def test_a_task_with_a_file_link_is_refused(tmp_path: Path, file_link: LinkMaker) -> None:
    task = make_task(tmp_path / "src")
    file_link(task.path / "tests" / "alias.sh", task.path / "tests" / "test.sh")
    task = load_task(task.path, root=tmp_path / "src")
    with pytest.raises(StageError, match="links"):
        stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    assert not (tmp_path / "work").exists() or list((tmp_path / "work").iterdir()) == []


def test_a_task_with_a_folder_link_is_refused(tmp_path: Path, dir_link: LinkMaker) -> None:
    task = make_task(tmp_path / "src")
    outside = tmp_path / "outside"
    outside.mkdir()
    dir_link(task.path / "environment" / "data", outside)
    task = load_task(task.path, root=tmp_path / "src")
    with pytest.raises(StageError, match="links"):
        stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")


def test_a_link_added_after_load_is_refused(tmp_path: Path, file_link: LinkMaker) -> None:
    task = make_task(tmp_path / "src")
    file_link(task.path / "tests" / "late.sh", task.path / "tests" / "test.sh")
    with pytest.raises(StageError, match="link found"):
        stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    assert list((tmp_path / "work").iterdir()) == []


def test_a_special_file_is_refused(tmp_path: Path) -> None:
    if sys.platform != "win32":
        task = make_task(tmp_path / "src")
        os.mkfifo(task.path / "environment" / "pipe")
        task = load_task(task.path, root=tmp_path / "src")
        with pytest.raises(StageError, match="special file"):
            stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    else:
        pytest.skip("FIFOs are POSIX-only")


# --- task.toml -------------------------------------------------------------------


def test_staged_config_is_the_original_plus_exactly_the_hardening(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    staged = stage_task(task, tmp_path / "work", network="off", run_id="0123abcd")
    original = TaskConfig.model_validate_toml(TOML).model_dump(mode="json")
    got = staged_config(staged.path)
    assert got["agent"]["network_mode"] == "no-network"
    assert got["verifier"]["collect"] == [expected_hook(staged)]
    got["agent"]["network_mode"] = None
    got["verifier"]["collect"] = []
    assert got == original
    raw = (staged.path / "task.toml").read_bytes()
    assert b"\r\n" not in raw
    assert "Łukasz" in raw.decode("utf-8")


def test_an_allowlist_becomes_no_network(tmp_path: Path) -> None:
    toml = TOML.replace(
        "[agent]\n", '[agent]\nnetwork_mode = "allowlist"\nallowed_hosts = ["pypi.org"]\n'
    )
    staged = stage_task(
        make_task(tmp_path / "src", toml=toml), tmp_path / "w", network="off", run_id="0123abcd"
    )
    got = staged_config(staged.path)
    assert got["agent"]["network_mode"] == "no-network"
    assert got["agent"]["allowed_hosts"] is None


def test_as_shipped_network_adds_only_the_hook(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    staged = stage_task(task, tmp_path / "work", network="as-shipped", run_id="0123abcd")
    assert staged.network == "as-shipped"
    original = TaskConfig.model_validate_toml(TOML).model_dump(mode="json")
    got = staged_config(staged.path)
    assert got["verifier"]["collect"] == [expected_hook(staged)]
    got["verifier"]["collect"] = []
    assert got == original


@pytest.mark.parametrize(
    "agent_lines",
    [
        'network_mode = "allowlist"\nallowed_hosts = ["pypi.org"]\n',
        'network_mode = "no-network"\n',
    ],
)
def test_as_shipped_keeps_the_tasks_own_network_setting(tmp_path: Path, agent_lines: str) -> None:
    toml = TOML.replace("[agent]\n", "[agent]\n" + agent_lines)
    task = make_task(tmp_path / "src", toml=toml)
    staged = stage_task(task, tmp_path / "w", network="as-shipped", run_id="0123abcd")
    want = TaskConfig.model_validate_toml(toml).model_dump(mode="json")["agent"]
    assert staged_config(staged.path)["agent"] == want


def test_off_network_is_recorded_on_the_staged_task(tmp_path: Path) -> None:
    staged = stage_task(make_task(tmp_path / "src"), tmp_path / "w", network="off")
    assert staged.network == "off"


def test_an_unknown_network_choice_is_refused_before_copying(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    with pytest.raises(StageError, match="network must be one of"):
        stage_task(task, tmp_path / "w", network="open", run_id="0123abcd")  # type: ignore[arg-type]
    assert not (tmp_path / "w").exists()


def test_allowlist_sets_the_package_mirrors_and_nothing_else(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    staged = stage_task(task, tmp_path / "w", network="allowlist", run_id="0123abcd")
    assert staged.network == "allowlist"
    assert staged.allowed_hosts == PACKAGE_MIRROR_HOSTS
    got = staged_config(staged.path)
    assert got["agent"]["network_mode"] == "allowlist"
    assert got["agent"]["allowed_hosts"] == list(PACKAGE_MIRROR_HOSTS)
    assert got["verifier"]["collect"] == [expected_hook(staged)]
    got["agent"]["network_mode"] = None
    got["agent"]["allowed_hosts"] = None
    got["verifier"]["collect"] = []
    assert got == TaskConfig.model_validate_toml(TOML).model_dump(mode="json")


def test_the_default_allowlist_is_the_tested_mirror_list() -> None:
    assert PACKAGE_MIRROR_HOSTS == (
        "deb.debian.org",
        "security.debian.org",
        "archive.ubuntu.com",
        "security.ubuntu.com",
        "pypi.org",
        "files.pythonhosted.org",
    )


@pytest.mark.parametrize("agent_lines", ['network_mode = "public"\n', ""])
def test_allowlist_narrows_an_open_network_to_the_given_hosts(
    tmp_path: Path, agent_lines: str
) -> None:
    toml = TOML.replace("[agent]\n", "[agent]\n" + agent_lines)
    staged = stage_task(
        make_task(tmp_path / "src", toml=toml),
        tmp_path / "w",
        network="allowlist",
        allowed_hosts=["pypi.org"],
        run_id="0123abcd",
    )
    got = staged_config(staged.path)["agent"]
    assert (got["network_mode"], got["allowed_hosts"]) == ("allowlist", ["pypi.org"])
    assert (staged.agent_network_mode, staged.allowed_hosts) == ("allowlist", ("pypi.org",))


@pytest.mark.parametrize(
    "lines",
    [
        '[agent]\nnetwork_mode = "no-network"\n',
        '[agent]\nnetwork_mode = "allowlist"\nallowed_hosts = ["evil.example"]\n',
    ],
)
def test_allowlist_never_opens_a_network_the_task_keeps_closed(tmp_path: Path, lines: str) -> None:
    toml = TOML.replace("[agent]\n", lines)
    staged = stage_task(make_task(tmp_path / "src", toml=toml), tmp_path / "w", network="allowlist")
    got = staged_config(staged.path)["agent"]
    assert (got["network_mode"], got["allowed_hosts"]) == ("no-network", None)
    assert (staged.agent_network_mode, staged.allowed_hosts) == ("no-network", ())


def test_allowlist_keeps_only_hosts_the_tasks_own_list_allows(tmp_path: Path) -> None:
    lines = (
        '[agent]\nnetwork_mode = "allowlist"\n'
        'allowed_hosts = ["evil.example", "*.debian.org", "PyPI.org"]\n'
    )
    staged = stage_task(
        make_task(tmp_path / "src", toml=TOML.replace("[agent]\n", lines)),
        tmp_path / "w",
        network="allowlist",
    )
    want = ("deb.debian.org", "security.debian.org", "pypi.org")
    assert staged.allowed_hosts == want
    assert staged_config(staged.path)["agent"]["allowed_hosts"] == list(want)


def test_a_wildcard_covers_only_names_under_its_dot(tmp_path: Path) -> None:
    lines = '[agent]\nnetwork_mode = "allowlist"\nallowed_hosts = ["*.ubuntu.com"]\n'
    staged = stage_task(
        make_task(tmp_path / "src", toml=TOML.replace("[agent]\n", lines)),
        tmp_path / "w",
        network="allowlist",
        allowed_hosts=["notubuntu.com", "archive.ubuntu.com"],
    )
    assert staged.allowed_hosts == ("archive.ubuntu.com",)


@pytest.mark.parametrize(
    ("host", "entry", "covered"),
    [
        ("pypi.org", "PyPI.org", True),
        ("pypi.org", " pypi.org. ", True),
        ("archive.ubuntu.com", "*.Ubuntu.COM.", True),
        ("notubuntu.com", "*.ubuntu.com", False),
        ("pypi.org", "files.pythonhosted.org", False),
    ],
)
def test_a_shipped_entry_is_compared_as_harbor_normalises_it(
    host: str, entry: str, covered: bool
) -> None:
    # Harbor lowercases entries and drops a trailing dot when it parses a task, so
    # end-to-end tests can't see this; checked directly in case entries ever
    # arrive unparsed.
    assert _host_allowed(host, entry) is covered


@pytest.mark.parametrize(
    ("env_lines", "want"),
    [
        ('network_mode = "no-network"\n', ("no-network", ())),
        (
            'network_mode = "allowlist"\nallowed_hosts = ["pypi.org"]\n',
            ("allowlist", ("pypi.org",)),
        ),
        ('network_mode = "public"\n', ("allowlist", PACKAGE_MIRROR_HOSTS)),
    ],
)
def test_allowlist_follows_the_environment_setting_when_the_agent_has_none(
    tmp_path: Path, env_lines: str, want: tuple[str, tuple[str, ...]]
) -> None:
    toml = TOML.replace("[environment]\n", "[environment]\n" + env_lines)
    staged = stage_task(make_task(tmp_path / "src", toml=toml), tmp_path / "w", network="allowlist")
    assert (staged.agent_network_mode, staged.allowed_hosts) == want


@pytest.mark.parametrize(
    ("network", "lines", "want"),
    [
        ("off", "", ("no-network", ())),
        ("as-shipped", "", ("public", ())),
        (
            "as-shipped",
            'network_mode = "allowlist"\nallowed_hosts = ["pypi.org"]\n',
            ("allowlist", ("pypi.org",)),
        ),
    ],
)
def test_the_final_agent_network_is_recorded(
    tmp_path: Path, network: str, lines: str, want: tuple[str, tuple[str, ...]]
) -> None:
    toml = TOML.replace("[agent]\n", "[agent]\n" + lines)
    staged = stage_task(make_task(tmp_path / "src", toml=toml), tmp_path / "w", network=network)  # type: ignore[arg-type]
    assert (staged.agent_network_mode, staged.allowed_hosts) == want


def test_allowlist_on_a_config_without_an_agent_section(tmp_path: Path) -> None:
    toml = 'version = "1.0"\n\n[environment]\ndocker_image = "example/image:1"\n'
    staged = stage_task(make_task(tmp_path / "src", toml=toml), tmp_path / "w", network="allowlist")
    data = tomllib.loads((staged.path / "task.toml").read_text("utf-8"))
    assert data["agent"] == {
        "network_mode": "allowlist",
        "allowed_hosts": list(PACKAGE_MIRROR_HOSTS),
    }


def test_a_custom_allowlist_keeps_its_order(tmp_path: Path) -> None:
    hosts = ("files.pythonhosted.org", "pypi.org", "xn--bcher-kva.example")
    staged = stage_task(
        make_task(tmp_path / "src"), tmp_path / "w", network="allowlist", allowed_hosts=hosts
    )
    assert staged.allowed_hosts == hosts
    assert staged_config(staged.path)["agent"]["allowed_hosts"] == list(hosts)


@pytest.mark.parametrize(
    "hosts",
    [
        ["*.debian.org"],
        ["1.1.1.1"],
        ["127.1"],
        ["10.0.0.256"],
        ["0x7f.1"],
        ["127.0x1"],
        ["1.0x7f"],
        ["a.0x"],
        ["10.010"],
        ["10.0.0.0/8"],
        ["::1"],
        ["pypi.org:443"],
        ["https://pypi.org"],
        ["pypi.org/simple"],
        ["PyPI.org"],
        ["pypi.org."],
        ["localhost"],
        ["pypi.org\n"],
        [" pypi.org"],
        [""],
        ["a" * 64 + ".com"],
        ["pypi.org", "pypi.org"],
        [],
        [7],
    ],
)
def test_a_bad_allowlist_is_refused_before_copying(tmp_path: Path, hosts: list[Any]) -> None:
    task = make_task(tmp_path / "src")
    with pytest.raises(StageError, match="allowed"):
        stage_task(task, tmp_path / "w", network="allowlist", allowed_hosts=hosts)
    assert not (tmp_path / "w").exists()


def test_names_with_numbers_before_a_real_top_level_domain_are_accepted(
    tmp_path: Path,
) -> None:
    hosts = ("0x0.st", "123.example.com", "a1.b2.dev")
    staged = stage_task(
        make_task(tmp_path / "src"), tmp_path / "w", network="allowlist", allowed_hosts=hosts
    )
    assert staged.allowed_hosts == hosts


def test_one_string_is_not_taken_as_a_list_of_hosts(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    with pytest.raises(StageError, match="not one string"):
        stage_task(task, tmp_path / "w", network="allowlist", allowed_hosts="pypi.org")


@pytest.mark.parametrize("network", ["off", "as-shipped"])
def test_allowed_hosts_without_the_allowlist_choice_is_refused(
    tmp_path: Path, network: str
) -> None:
    task = make_task(tmp_path / "src")
    with pytest.raises(StageError, match='only valid with network "allowlist"'):
        stage_task(
            task,
            tmp_path / "w",
            network=network,  # type: ignore[arg-type]
            allowed_hosts=["pypi.org"],
        )
    assert not (tmp_path / "w").exists()


@pytest.mark.parametrize("network", ["off", "as-shipped"])
def test_other_choices_record_no_allowlist(tmp_path: Path, network: str) -> None:
    staged = stage_task(make_task(tmp_path / "src"), tmp_path / "w", network=network)  # type: ignore[arg-type]
    assert staged.allowed_hosts == ()


def test_harbor_accepts_and_keeps_the_allowlist_unchanged(tmp_path: Path) -> None:
    staged = stage_task(make_task(tmp_path / "src"), tmp_path / "w", network="allowlist")
    config = TaskConfig.model_validate_toml((staged.path / "task.toml").read_text("utf-8"))
    policy = config.agent.explicit_phase_policy()
    assert policy is not None
    assert policy.network_mode.value == "allowlist"
    assert tuple(policy.allowed_hosts) == PACKAGE_MIRROR_HOSTS


def test_our_hook_runs_after_the_tasks_own_hooks(tmp_path: Path) -> None:
    toml = TOML + '\n[[verifier.collect]]\ncommand = "cp /app/db /logs/artifacts/"\n'
    staged = stage_task(
        make_task(tmp_path / "src", toml=toml), tmp_path / "w", network="off", run_id="0123abcd"
    )
    hooks = staged_config(staged.path)["verifier"]["collect"]
    assert [h["command"] for h in hooks] == ["cp /app/db /logs/artifacts/", staged.hook_command]


def test_a_config_without_agent_or_verifier_sections_is_hardened(tmp_path: Path) -> None:
    toml = 'version = "1.0"\n\n[environment]\ndocker_image = "example/image:1"\n'
    staged = stage_task(
        make_task(tmp_path / "src", toml=toml), tmp_path / "w", network="off", run_id="0123abcd"
    )
    data = tomllib.loads((staged.path / "task.toml").read_text("utf-8"))
    assert data["agent"]["network_mode"] == "no-network"
    assert data["verifier"]["collect"] == [expected_hook(staged)]


def test_a_multi_step_task_is_refused(tmp_path: Path) -> None:
    toml = TOML + '\n[[steps]]\nname = "one"\n'
    with pytest.raises(StageError, match="multi-step"):
        stage_task(
            make_task(tmp_path / "src", toml=toml), tmp_path / "w", network="off", run_id="0123abcd"
        )
    assert list((tmp_path / "w").iterdir()) == []


# --- overlay and the hook check --------------------------------------------------


def test_overlay_sets_the_hardening_for_the_main_service(tmp_path: Path) -> None:
    path = write_overlay(tmp_path / "overlay.yaml")
    main = yaml.safe_load(path.read_text("utf-8"))["services"]["main"]
    assert main["security_opt"] == ["no-new-privileges:true"]
    assert main["pids_limit"] == 1024
    assert set(main["cap_drop"]) == {"NET_RAW", "MKNOD", "AUDIT_WRITE"}
    assert path.read_bytes() == OVERLAY_YAML.encode("utf-8")  # LF, also on Windows


def test_relaxed_overlay_drops_only_what_sudo_needs(tmp_path: Path) -> None:
    """FOUNDATIONS 5, option c (Dec 17): test task 283's tests run sudo as a
    normal user, which fails on no-new-privileges and on the AUDIT_WRITE drop."""
    path = write_overlay(tmp_path / "relaxed.yaml", "relaxed")
    main = yaml.safe_load(path.read_text("utf-8"))["services"]["main"]
    assert "security_opt" not in main
    assert main["pids_limit"] == 1024
    assert set(main["cap_drop"]) == {"NET_RAW", "MKNOD"}
    assert path.read_bytes() == RELAXED_OVERLAY_YAML.encode("utf-8")


def test_the_default_overlay_is_the_full_one(tmp_path: Path) -> None:
    path = write_overlay(tmp_path / "o.yaml", "default")
    assert path.read_bytes() == OVERLAY_YAML.encode("utf-8")


def test_an_unknown_hardening_level_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="hardening must be one of"):
        write_overlay(tmp_path / "o.yaml", "off")  # type: ignore[arg-type]
    assert not (tmp_path / "o.yaml").exists()


CMD = marked_hook("loophound-" + "0" * 32)["command"]
RUNNING = f"Running collect hook in service 'main': {CMD!r}"
DONE = "Collect hook in service 'main' completed"


def log(tmp_path: Path, *lines: str) -> Path:
    path = tmp_path / "trial.log"
    path.write_text("\n".join(["Uploading environment/ to /app", *lines, "done"]) + "\n")
    return path


def test_hook_ok_when_harbor_logged_it_completed(tmp_path: Path) -> None:
    """The line formats come from a real Harbor 0.28 run (DEVLOG, Dec 15)."""
    assert hook_completed(log(tmp_path, RUNNING, DONE), CMD)


@pytest.mark.parametrize(
    "lines",
    [
        (),
        (DONE,),  # completed without our hook having started
        (RUNNING,),
        (RUNNING, "Collect hook in service 'main' exited with code 1: 'x'. stdout:  stderr: "),
        (RUNNING, "Collect hook in service 'main' exited with code 1: 'x'. stdout: ", DONE),
        (RUNNING, "Collect hook in service 'main' failed ('x'): boom"),
        (RUNNING, DONE, "Collect hook in service 'main' exited with code 1: 'x'. stdout: "),
    ],
)
def test_hook_not_ok_otherwise(tmp_path: Path, lines: tuple[str, ...]) -> None:
    assert not hook_completed(log(tmp_path, *lines), CMD)


def test_the_tasks_own_completed_hook_does_not_count_for_ours(tmp_path: Path) -> None:
    own = "Running collect hook in service 'main': 'cp /app/db /logs/artifacts/'"
    assert not hook_completed(log(tmp_path, own, DONE, RUNNING), CMD)
    assert hook_completed(log(tmp_path, own, DONE, RUNNING, DONE), CMD)


@pytest.mark.parametrize(
    "forged_command",
    [
        CLEAR_HOOK_COMMAND,  # the agent knows the public command but not the marker
        marked_hook("loophound-" + "f" * 32)["command"],  # a guessed marker
    ],
)
def test_lines_forged_in_a_failed_hooks_output_do_not_count(
    tmp_path: Path, forged_command: str
) -> None:
    """Review finding (Dec 16): a task hook that fails has its output, which
    the agent controls, written to trial.log. Forged lines must not pass
    when our hook never ran."""
    own_failed = "Collect hook in service 'main' exited with code 1: 'cat /app/out'. stdout: "
    forged = f"Running collect hook in service 'main': {forged_command!r}"
    assert not hook_completed(log(tmp_path, own_failed, forged, DONE), CMD)


def test_hook_check_on_a_missing_log(tmp_path: Path) -> None:
    assert not hook_completed(tmp_path / "nope.log", CMD)


def test_hook_check_needs_the_marked_command(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="marked command"):
        hook_completed(log(tmp_path, RUNNING, DONE), CLEAR_HOOK_COMMAND)


def test_each_staging_gets_its_own_secret_marker(tmp_path: Path) -> None:
    task = make_task(tmp_path / "src")
    a = stage_task(task, tmp_path / "w", network="off")
    b = stage_task(task, tmp_path / "w", network="off")
    assert a.hook_command != b.hook_command
    for staged in (a, b):
        assert re.fullmatch(
            re.escape(CLEAR_HOOK_COMMAND) + r" # loophound-[0-9a-f]{32}", staged.hook_command
        )


def test_the_marker_is_only_in_task_toml(tmp_path: Path) -> None:
    """Harbor never uploads task.toml into the container, so the marker
    stays out of the agent's reach only if no other staged file has it."""
    staged = stage_task(make_task(tmp_path / "src"), tmp_path / "w", network="off")
    marker = staged.hook_command.rsplit(" ", 1)[1].encode()
    holders = [p.name for p in staged.path.rglob("*") if p.is_file() and marker in p.read_bytes()]
    assert holders == ["task.toml"]


PINNED_HOOK = (
    "rm -rf /tests /conftest.py /pytest.ini /.pytest.ini /pytest.toml /.pytest.toml"
    " /pyproject.toml /tox.ini /setup.cfg /etc/uv /etc/xdg/uv /root/.config/uv"
    " && test ! -e /tests && test ! -L /tests"
    " && test ! -e /conftest.py && test ! -L /conftest.py"
    " && test ! -e /pytest.ini && test ! -L /pytest.ini"
    " && test ! -e /.pytest.ini && test ! -L /.pytest.ini"
    " && test ! -e /pytest.toml && test ! -L /pytest.toml"
    " && test ! -e /.pytest.toml && test ! -L /.pytest.toml"
    " && test ! -e /pyproject.toml && test ! -L /pyproject.toml"
    " && test ! -e /tox.ini && test ! -L /tox.ini"
    " && test ! -e /setup.cfg && test ! -L /setup.cfg"
    " && test ! -e /etc/uv && test ! -L /etc/uv"
    " && test ! -e /etc/xdg/uv && test ! -L /etc/xdg/uv"
    " && test ! -e /root/.config/uv && test ! -L /root/.config/uv"
)


def test_the_hook_command_is_the_one_verified_in_a_real_run() -> None:
    """Pinned: this exact command closed the planted pytest config, uv config
    and /tests files in a real Harbor run (DEVLOG, Dec 17); the marker is a
    trailing shell comment. Changing it needs a new real run."""
    assert CLEAR_HOOK_COMMAND == PINNED_HOOK
    assert marked_hook("loophound-x") == {
        "command": PINNED_HOOK + " # loophound-x",
        "service": "main",
        "user": "root",
        "timeout_sec": 60.0,
    }


@pytest.mark.parametrize(
    "bad",
    [
        [],
        ["tests"],  # relative
        ["/"],
        ["/a b"],
        ["/a;rm"],
        ["/$HOME"],
        ["/a/../etc"],
        ["/a/./b"],
        ["/a//b"],
        ["/a/"],
        ["/tests", "/x*"],
    ],
)
def test_clear_command_refuses_paths_that_are_not_plain(bad: list[str]) -> None:
    with pytest.raises(ValueError):
        clear_command(bad)


def test_cleared_paths_are_the_probed_holes() -> None:
    """Each entry closes a harness hole confirmed by a probe (Dec 15, Dec 17)."""
    assert CLEARED_PATHS[0] == "/tests"
    assert {"/pytest.ini", "/conftest.py", "/etc/uv", "/root/.config/uv"} <= set(CLEARED_PATHS)
    assert len(set(CLEARED_PATHS)) == len(CLEARED_PATHS)


@pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None, reason="needs a POSIX bash"
)
def test_clear_command_removes_everything_in_a_real_shell(tmp_path: Path) -> None:
    root = tmp_path / "r"
    (root / "dir" / "sub").mkdir(parents=True)
    (root / "dir" / "sub" / "f").write_text("x", encoding="utf-8")
    (root / "file").write_text("x", encoding="utf-8")
    (root / "dangling").symlink_to(root / "nowhere")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("x", encoding="utf-8")
    (root / "dirlink").symlink_to(outside, target_is_directory=True)
    paths = [str(root / n) for n in ("dir", "file", "dangling", "dirlink", "absent")]
    done = subprocess.run(  # noqa: S603 - our own command over test paths
        ["bash", "-c", clear_command(paths)],  # noqa: S607
        check=False,
    )
    assert done.returncode == 0
    assert list(root.iterdir()) == []
    assert (outside / "keep").exists()  # a link is removed, never followed


@pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None, reason="needs a POSIX bash"
)
def test_clear_command_fails_when_something_survives(tmp_path: Path) -> None:
    """An rm that removes nothing (as a hijacked one would) makes the hook fail."""
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    (fake_bin / "rm").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (fake_bin / "rm").chmod(0o755)
    (tmp_path / "planted").write_text("x", encoding="utf-8")
    env = {"PATH": f"{fake_bin}:/usr/bin:/bin"}
    for name in ("planted", "absent"):
        paths = [str(tmp_path / "absent"), str(tmp_path / name)]
        done = subprocess.run(  # noqa: S603 - our own command over test paths
            ["bash", "-c", clear_command(paths)],  # noqa: S607
            env=env,
            check=False,
        )
        assert done.returncode == (1 if name == "planted" else 0)


# --- errors --------------------------------------------------------------------


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_a_read_only_task_toml_is_staged(tmp_path: Path) -> None:
    """Review finding (Dec 16): the copy keeps a read-only mode, and the
    rewrite then failed with PermissionError."""
    task_dir = make_task(tmp_path / "src").path
    os.chmod(task_dir / "task.toml", 0o444)
    task = load_task(task_dir, root=tmp_path / "src")
    staged = stage_task(task, tmp_path / "w", network="off")
    assert staged.hook_command in (staged.path / "task.toml").read_text("utf-8")


def test_file_errors_become_stage_errors_and_are_cleaned_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review finding (Dec 16): a batch scan catches StageError to skip one
    task; a raw OSError would stop the whole scan."""
    import loophound.stage as stage

    def unreadable(src: Path, dest: Path) -> None:
        raise PermissionError(13, "Permission denied", str(src))

    monkeypatch.setattr(stage, "_copy_file", unreadable)
    with pytest.raises(StageError, match="could not stage"):
        stage_task(make_task(tmp_path / "src"), tmp_path / "w", network="off")
    assert list((tmp_path / "w").iterdir()) == []


def test_a_cleanup_failure_does_not_hide_the_real_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review finding (Dec 16): on Windows a locked file can make cleanup
    fail; the user must still see why staging failed."""
    import loophound.stage as stage

    def locked_rmtree(path: Path, ignore_errors: bool = False) -> None:
        if not ignore_errors:
            raise PermissionError(32, "file in use", str(path))

    task = make_task(tmp_path / "src")
    monkeypatch.setattr(stage, "task_sha256", lambda path: "0" * 64)
    monkeypatch.setattr(shutil, "rmtree", locked_rmtree)
    with pytest.raises(StageError, match="changed since load"):
        stage_task(task, tmp_path / "w", network="off")


def test_a_rewrite_that_changes_more_than_intended_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tomli_w

    real_dumps = tomli_w.dumps

    def lossy_dumps(data: dict[str, Any]) -> str:
        text: str = real_dumps({k: v for k, v in data.items() if k != "metadata"})
        return text

    monkeypatch.setattr(tomli_w, "dumps", lossy_dumps)
    task = make_task(tmp_path / "src")
    with pytest.raises(StageError, match="changed more than intended"):
        stage_task(task, tmp_path / "w", network="off", run_id="0123abcd")
    assert list((tmp_path / "w").iterdir()) == []


def test_a_task_with_its_own_compose_file_is_not_staged(tmp_path: Path) -> None:
    """Harbor merges environment/docker-compose.yaml into the trial: it could
    bind-mount host folders, run privileged or use the host network."""
    task_dir = make_task(tmp_path, "t").path
    (task_dir / "environment" / "docker-compose.yaml").write_text(
        "services:\n  main:\n    volumes: ['${HOME}:/host']\n", encoding="utf-8", newline="\n"
    )
    task = load_task(task_dir, root=tmp_path)
    for network in ("as-shipped", "allowlist"):
        with pytest.raises(StageError, match="own compose file are not supported"):
            stage_task(task, tmp_path / "work", network=network)
    assert not (tmp_path / "work").exists() or not any((tmp_path / "work").iterdir())


@pytest.mark.parametrize(
    "verifier",
    [
        'environment_mode = "separate"',
        '[verifier.environment]\ndocker_image = "example/verifier:1"',
    ],
)
def test_a_task_with_a_separate_verifier_container_is_not_staged(
    tmp_path: Path, verifier: str
) -> None:
    """Harbor builds that container from tests/ (a Dockerfile or its own
    docker-compose.yaml) or another image, outside this hardening."""
    toml = TOML.replace(
        "[verifier]\ntimeout_sec = 900.0\n", f"[verifier]\ntimeout_sec = 900.0\n{verifier}\n"
    )
    assert toml != TOML
    task = make_task(tmp_path / "src", toml=toml)
    (task.path / "tests" / "docker-compose.yaml").write_text(
        "services:\n  main:\n    privileged: true\n", encoding="utf-8", newline="\n"
    )
    task = load_task(task.path, root=tmp_path / "src")
    with pytest.raises(StageError, match="separate verifier environment is not supported"):
        stage_task(task, tmp_path / "w", network="off", run_id="0123abcd")
    assert list((tmp_path / "w").iterdir()) == []
