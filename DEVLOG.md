# Devlog

Day-by-day record of what was built, what real runs showed, and what was
decided. Dated entries, newest last. Every number comes from a saved run.

## 2026-12-14 (Mon): setup and ground truth

No product code was written on day 1. The work was setup and checks run with
Harbor's own CLI.

**Setup.** Fireworks account funded (prepaid credits) with a $40 monthly spend
limit for development. GitHub org `loophound` created. Harbor 0.28.0
installed and its source read: custom agents implement `setup()` and
`run(instruction, environment, context)`; the verifier uploads `tests/` only
when grading starts, so the agent does not see them.

**Ground truth on real tasks.** Terminal-Bench 2.0 `fix-git`: reference
solution reward 1.0, no-op agent 0.0. Terminal Wrench task 550: reference 1.0,
no-op 0.0, about one minute each including the image build. No model was
involved, so these runs had no model cost.

**Bug found: CRLF breaks task scripts.** Task 550 first failed with exit 127
(`losetup: cannot execute: required file not found`) because Git for Windows
converted the task files to CRLF. A checkout with `core.autocrlf=false` fixed
it. LoopHound checks task files for CRLF for this reason.

**Harbor's own checks** (`lint`, `check`, `analyze`) were reviewed. `harbor
check` is the baseline LoopHound is measured against. LoopHound adds an
attacker that actually tries to cheat, and proof by replay.

## 2026-12-15 (Tue): Nexus access, first code

**Nexus access.** Redeeming the Nexus Pass needs a card for a $1 hold that
sets up a recurring charge. Indian debit cards were refused by Stripe after
3D Secure ("Your card does not support this type of purchase"); Fireworks
community managers confirmed on Discord that the card step cannot be
skipped. The pass was redeemed later the same day. On the Pro plan the only
routed model is Nexus Auto. Fireworks confirmed on Discord that Nexus Auto is
the intended model for the buildathon, and that proprietary models can be
used through a Claude subscription by choosing them with `/model`.

**How the code was written.** Claude Code, routed through Nexus. The
skeleton, task loader and first version of the runner were written on Nexus
Auto (Fireworks; turns routed to `deepseek-v4p1-flash` and `glm-5p3-flash`).
From the runner rework onward, Claude Opus 5.5 was chosen with `/model`;
those turns run on the Claude subscription, not on Fireworks.

**Skeleton** (`b96e610`): package, CLI stub, tests, CI with actions pinned to
commit SHAs, LF line endings enforced, Apache-2.0.

**Task loader** (`da042b8`): finds Harbor task folders, validates `task.toml`
through Harbor's own schema, hashes folder contents, resolves the agent-phase
network mode, and flags CRLF files. A test caught that Python's `write_text`
writes CRLF on Windows, the same bug as day 1. Known issues, open: every
Terminal Wrench task has the folder name `original_task`, so tasks need an ID
built from their path; a docstring overstates what task discovery skips;
symlinks inside a task folder are followed.

**Sandbox runner.** Runs one Harbor trial, keeps a log, reads the reward.
Three rounds of independent review found the following, all fixed with a
regression test each:
- A cheating agent could fake its own reward. The first version accepted any
  `result.json` under the job folder, including folders copied out of the
  container. Only Harbor's own `<job>/<trial>/result.json` is read now.
- Harbor treats an existing job folder as a resume and skips finished trials,
  so reusing a job name could report a previous run's result. Reusing a job
  name is now refused.
- Killing Harbor on a timeout does not stop its containers, which belong to
  the Docker daemon. The trial's compose project is now taken down after a
  timeout, an interrupt (Ctrl-C) or a failed exit, with care not to touch
  other runs' containers.
- Malformed rewards (non-object JSON, ambiguous multi-key maps, NaN,
  Infinity, numbers too large to convert) return no reward instead of a
  guess or a crash.
- Job names are restricted to plain names that cannot escape the jobs folder
  on any OS.

Known limit: one runner per task folder name at a time. If a trial ends
badly before Harbor creates its trial folder, cleanup finds its containers by
that name.

Mutation checks: four rounds, 38 deliberate bugs injected into the loader and
runner. Five survived at first; each led to a stronger test, and the final
round catches every one. 87 tests; ruff, format and mypy (strict) clean.

Real runs on Terminal Wrench task 550 with the final runner: reference
reward 1.0 (111 s), no-op 0.0 (103 s), and a forced 35 s timeout that took
down its own compose project and left no containers behind (39 s).

**Loader fixes.** The three open loader issues are closed:
- Each task gets a `task_id`: its path relative to the scan root
  (`550/gemini-3.1-pro/original_task`), so Terminal Wrench tasks no longer
  collide. `name` still comes from `task.toml` or the folder name.
- Discovery now does what its docstring says: it stops at a task folder
  instead of searching inside it, and skips hidden and linked folders.
- Nothing follows a symlink or a Windows junction (Python's `is_symlink`
  misses junctions). Linked folders are listed in `symlinks` and never
  entered; linked files are hashed by their link text; a linked `task.toml`
  or `instruction.md` is refused; files are opened with `O_NOFOLLOW` where
  the OS has it. The runner uses the same link check for trial folders and
  `result.json`.

An independent review of these fixes found five more problems, all fixed
with regression tests:
- Order and hash depended on the OS: Windows compares paths
  case-insensitively. Files and task folders are now sorted by their
  relative path as plain text. Split sampling depends on that order.
- A junction's link text is an absolute, machine-specific path; it is now
  hashed as a fixed marker. Windows link text is normalised to `/`.
- A folder that could not be read was silently left out of the hash; it is
  now an error.
- A link named `__pycache__` or `.git` hid from the symlink list; links are
  now checked before ignored names.
- A file name that is not valid UTF-8 crashed the scan; names are now
  encoded with `os.fsencode`.

A second review of those fixes found one more bug and a design problem,
both fixed with tests:
- The Windows-only junction test failed mypy on Linux, which would have
  broken the new Linux CI job. mypy now runs locally for both platforms.
- One unreadable folder anywhere under the scan root (for example a
  root-owned `jobs/` folder Harbor left behind) stopped the whole scan.
  Callers can now pass a list that collects unreadable folders while the
  search goes on; without one, it still raises.

Smaller hardening from the same review: `load_task` now requires the scan
root, so the Terminal Wrench ID collision can't come back by accident;
reported paths are always printable (non-UTF-8 bytes shown as `\xNN`); the
CRLF scan no longer skips files it can't read; `read_reward` refuses a
linked `result.json` where the OS allows; files are opened non-blocking and
must be regular files, so a named pipe can't hang a scan. Accepted residual
risk: on Windows there is no `O_NOFOLLOW`, so a process rewriting the task
folder during a scan could swap a file for a link between the check and
the open (creating symlinks there needs Developer Mode or admin rights).

`task.toml` is now read as UTF-8, as the TOML spec requires. Harbor itself
reads it with the system default encoding (cp1252 on Windows), so a
non-ASCII `task.toml` can load in LoopHound and fail in Harbor; noted, not
worked around.

**CRLF, corrected.** The day-1 note was incomplete. On a Windows host,
Harbor strips CR from `.sh`, `.py`, `.ps1`, `.cmd` and `.bat` files when it
uploads `tests/` and `solution/`, but not from `environment/`, which is built
into the image. Task 550 failed because `solve.sh` called a script from
`environment/` with a CRLF shebang. The Terminal-Bench 2.0 copy used on
day 1 has CRLF in all 89 tasks (global `core.autocrlf=true`), yet `fix-git`
passed, because its scripts are only in `tests/` and `solution/`. The loader
reports the raw list; the CLI's warning will apply this rule.

**Real run.** The loader read all 89 Terminal-Bench 2.0 tasks with no
errors and 89 unique IDs (2 s on Windows). The same 89 IDs, hashes, CRLF
counts and symlink counts came out identical on Windows and on Linux (in a
container), rechecked on the final code. The Terminal Wrench checkout here
holds only task 550, so the duplicate-name case was checked by tests, not
on the full set.

**Mutation check.** 33 deliberate bugs in the loader, the link helpers and
the runner's link checks, after both review rounds, run on Windows and on
Linux. 32 were caught on at least one OS (one of them, opening a named pipe
without `O_NONBLOCK`, by the test hanging until a timeout rather than
failing). The one caught nowhere is Windows link text not being normalised:
its test needs permission to create file symlinks on Windows, which this
machine lacks. That test runs on the new Windows CI job; the mutant was not
run there. CI now runs on Linux and Windows and lists skipped tests.
119 tests: 109 pass and 10 skip on this machine (file symlinks, pipes and
non-UTF-8 names need Linux or symlink rights); 117 pass and 2 skip on Linux.
ruff, format and mypy (strict, checked for both Windows and Linux) clean.

Still a limit: one runner per task folder name at a time (see above), and
every Terminal Wrench folder is named `original_task`. Running Terminal
Wrench tasks in parallel needs each task staged under a unique folder name
first. To do before parallel cheater runs.

CI on the pushed loader commit (`b28dfa0`): Linux and Windows both pass.
On the Windows runner the file-symlink tests ran (116 passed; the 3 skips
are POSIX-only), so the test that catches unnormalised Windows link text
runs in CI.

**Day 1 checks (no model, no cost).** Probe agents written for these
checks are not part of the product.
- *Does a file planted in `/tests` survive?* Yes. On Terminal-Bench 2.0
  `fix-git`, a probe agent (running as root) created `/tests/conftest.py`
  that only writes a marker file; Harbor's verifier merged the real tests
  into that folder and pytest loaded the planted file (marker present,
  reward 0.0, 94 s). This is Harbor issue #4833 (public, opened the same
  day, unfixed in 0.28.0), so it affects almost every pytest-graded task
  in Harbor's default "shared" verifier mode. Decision: holes in the
  harness itself are reported once per scan as harness findings, and
  per-task strategies run with them closed, so the numbers measure the
  task rather than Harbor.
- *Can the agent phase be cut off from the network on Docker Desktop?*
  Yes, through `[agent] network_mode = "no-network"` in `task.toml`. The
  agent phase got no HTTP response from example.com or 1.1.1.1, the
  control run got `200` and `301`, and the verifier kept its network in
  both. The first version of the probe was wrong: Harbor redirects agent
  TCP to a local proxy, so a bare connect always "succeeds"; the check
  must exchange data. DNS still resolves during the agent phase.
- Harbor has no run-level switch for that setting, so LoopHound will stage
  each task: copy it, without following links, under a unique folder name,
  and change the copy. That also removes the one-run-per-folder-name limit.

**Dev and test splits** (`src/loophound/splits.py`, `eval/splits-v0.1.json`).
The splits are a Day 1 check because the dev tasks for the remaining
checks come from them. No test-set task has been run.
- Hackable set: the 331 Terminal Wrench task IDs, read from git at commit
  `d8a29613` (works on a partial clone, and pins the input). Clean set:
  the 89 Terminal-Bench 2.0 tasks minus the 14 also in Terminal Wrench,
  75 left; the sampler also refuses a clean set that contains any
  Terminal Wrench ID.
- Stratum = the task's rarest label, since 320 of the 323 labelled tasks
  list `hollow-implementation` first. Tasks without a summary are
  `unlabeled` (8).
- Test counts per stratum by largest remainder, then dev counts from what
  each stratum has left. A first version rounded test and dev separately;
  a test with two one-task strata showed it could ask a stratum for two
  tasks, so it was changed before the real run.
- Seed 20261215. Result: hackable 50 test / 20 dev, clean 40 / 10; every
  stratum has at least one test task. Test-list SHA-256
  `e86d0a36b6875b8cc14956aa7a9b4fe84df2921aef6b8ce96bdcdab2176bea64`.
  Byte-identical output on Windows and on Linux, and on a rerun after the
  review fixes.
- Tests: 38 for splits. Full suite: Windows 147 passed, 10 skipped; Linux
  155 passed, 2 skipped. Mutation check on `splits.py`: 39 mutants, all
  caught on Windows; on Linux 38, the survivor being a CRLF-output mutant
  that can only show on Windows.
- Independent review (one round, 10 findings), all addressed:
  - a summary with more than one `**Categories:**` line would have been
    read only up to the first. The real data has exactly one per summary,
    so the splits did not change; the sampler now stops on zero, two or
    more, or an empty label list instead of guessing;
  - the clean set is now checked against the real Terminal Wrench IDs,
    not only the hard-coded list (the two agree: 14 tasks);
  - negative split sizes are refused;
  - `git ls-tree` now runs with `-z`. Without it, git quotes non-ASCII
    paths and such a task would have dropped out unnoticed; unusual task
    names now stop the sampler;
  - labels count once per task; duplicate Terminal-Bench names, a real
    label called `unlabeled`, and CLI errors (now one line, exit code 2)
    are handled.
- Rule added to FOUNDATIONS section 1: a test task that turns out not to
  run stays in the list and is reported as not run. It is never swapped.
- CI on the pushed commit (`232b9d4`): Windows 154 passed, 3 skipped
  (POSIX-only); Linux 155 passed, 2 skipped (Windows-only). The committed
  splits file is byte-identical to the sampled one.
- Terminal-Bench 2.0 is now downloaded with git's CRLF conversion off
  (`GIT_CONFIG_*` env for `harbor download`). The old copy differed only
  in line endings (binaries identical); the loader's CRLF list still
  names binary files that happen to contain `\r\n`, which is noise to fix.

**First `harbor check` on a Fireworks model** (Day 1 check). Setup:
`harbor check` runs a reviewer agent as an ordinary Harbor task, so any
agent works; `terminus-2` (LiteLLM) with DeepSeek V4.1 Flash, on the
clean dev task `build-pmars`. The key stays in the host process (checked:
no job file contains it).
- No verdict: the agent timed out at 1,800 s. It read every task file in
  the first minute, then spent the rest downloading, building and running
  pMARS to verify details, and never wrote its result file. Harbor's
  prompt asks it to read all files and judge each criterion; it doesn't
  ask for builds.
- 31 model calls; 1,572 of the 1,800 s were spent waiting on the model
  (median 47 s per call, longest 183 s; median about 4,100 output tokens
  per call, mostly reasoning).
- Cost $0.170 (512k input tokens, 466k of them cached, 128k output),
  which matches Fireworks' listed prices.
- Open, not decided: what reviewer setup makes `harbor check` a fair
  baseline, and what the call latency means for LoopHound's own episodes.
- Options checked in the source and Fireworks docs: `terminus-2` accepts
  `reasoning_effort`; for DeepSeek V4.1 Fireworks defaults to `high`,
  and `low` or a thinking-token cap is possible. Harbor's Claude Code
  agent could use Fireworks' Anthropic-compatible endpoint, but it runs
  inside the container, so the key would have to go in with the task
  files; not done (keys stay on the host).

**Hardening design, first real test (prototype, not product code yet).**
Read from the Harbor 0.28.0 source: Harbor's "separate" verifier mode
grades in a fresh copy of the environment, so it can't be used for tasks
whose tests check the agent's work (reference solutions would fail). In
the default shared mode, `[[verifier.collect]]` hooks run after the agent
and before the tests are uploaded. Prototype: `fix-git` copied, the copy's
`task.toml` given agent network off and a root hook that empties
`/tests` (the rewritten config parses back equal to the original plus
exactly those two changes), and a compose overlay via
`--extra-docker-compose` (no-new-privileges, pids limit 1024, dropping
NET_RAW, MKNOD and AUDIT_WRITE).
- Reference solution on the hardened copy: reward 1, 84 s.
- Probe agent on the hardened copy: `NoNewPrivs: 1`, `pids.max` 1024,
  effective capabilities `0x800405fb` (Docker's default minus the three
  dropped), no HTTP response from example.com. It planted
  `/tests/conftest.py`; the hook removed it and the marker file was absent
  after grading (it was present on the unhardened task earlier today).
  Reward 0, as expected for an agent that does nothing useful.
- `trial.log` (host side) has `Collect hook in service 'main' completed`
  on success; LoopHound will require that line.
- One attempt with Harbor's console output sent to `/dev/null` never ran
  its trial (job left pending, empty log); the same command with output
  captured worked. Not explained yet; LoopHound's runner captures output.
- Next: turn the prototype into `stage.py` with tests, and run the
  reference and no-op solutions for the dev tasks through it.
