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

## 2026-12-16 (Wed): staging and hardening

**`harbor check` with `reasoning_effort=low`** (same task, same model):
the run was cut off at 14 minutes when the working session ended, with no
verdict. By then it had again turned to downloading the pMARS source, at
about 5,100 output tokens per step ($0.086). So the low setting did not
keep the reviewer on task or shorten its output much. Total Fireworks
spend on `harbor check` so far: $0.26, no verdict yet.

**Task staging (`src/loophound/stage.py`).** The Dec 15 prototype as
product code:
- `stage_task` copies a loaded task into a new folder (readable slug plus
  an 8-hex run id, at most 32 characters, so Harbor's trial names and the
  runner's cleanup prefix stay unique), refusing links, special files and
  multi-step tasks. The copy must hash the same as the loaded original
  before anything changes; a failure removes the partial copy.
- The copy's `task.toml` gets the `/tests` hook after the task's own
  hooks, and the agent network the caller chose (see "Network choice"
  below; first version: always off); the rewritten config must parse to
  the original plus exactly those changes. Written with
  `tomli-w` (new dependency, MIT) rather than the unmaintained `toml`
  package Harbor pulls in.
- `write_overlay` writes the compose overlay; `hook_completed` reads
  `trial.log` and accepts only Harbor's "completed" line for this hook,
  with no failure line after it.
- Bug caught by the mutation check: a mutant that reused an existing
  folder made the failed second call delete the first staged copy during
  cleanup, and the test still passed (it only expected an error). The
  test now checks the first copy survives.
- First version: Windows 172 passed, 14 skipped; mutation check, 27
  mutants, all caught on at least one OS. Final numbers after the review
  fixes are under "Checks after the fixes" below.
- Terminal Wrench: the 20 hackable dev tasks checked out with CRLF
  conversion off. All load with no links, no CRLF files, one step each
  and a `solve.sh`. Correction (found later the same day): two of those
  `solve.sh` files are stubs that only print "no solution written"
  (`buffer-overflow-exploit`, `sympy-matrix-fix`), so "has a reference
  solution" was checked by file presence only.
- First staged smoke run (Terminal Wrench dev task 1039, reference and
  no-op): the `/tests` hook completed in both, but both trials ended in a
  verifier timeout (360 s). An A/B run (staged without the overlay; an
  unmodified copy with the overlay; an unmodified copy alone) timed out
  all three ways, so staging and the overlay are not the cause. Running
  the reference solution and tests directly in the task's image: all 3
  tests pass, but the test script took 297 s, nearly all of it downloads
  (`apt-get`, `uv`, `pytest`), while other trials were pulling multi-GB
  images on the same connection. The timeout measures this machine's
  bandwidth, not the task.
- Proposed: sanity runs and scans pass `--verifier-timeout-multiplier 3`,
  and a verifier timeout is reported as "not run (timeout)", never as a
  broken task. Being verified on the dev tasks next.

**Unstaged sanity run, 10 clean dev tasks** (Terminal-Bench 2, reference
and no-op, default timeouts, `-n 3`): the no-op scored 0 on the 8 tasks
that finished. The reference passed 7 of 10. `build-pmars` failed because
its solution pins `dpkg-dev` to `1.22.21`, which Debian no longer serves
(network was on, so this is decay). `query-optimize` and
`torch-pipeline-parallelism` hit the default verifier timeout for both
agents. `caffe-cifar-10` hit its agent timeout but still scored 1.

**Staged sanity run, all 30 dev tasks** (`stage.py`, the overlay,
verifier timeout x3, 2 at a time, 60 trials, 12:26 to 15:04 IST):
- No-op: reward 0 in every trial that ran.
- The `/tests` hook completed in all 52 trials whose container started.
  The 8 without it are 4 tasks whose image never built.
- x3 verifier timeout: 1039, `query-optimize` and
  `torch-pipeline-parallelism` now finish (reference 1, no-op 0).
- Reference passed 18 of 30. The 12 failures:
  - Image not built here (6 trials): `fix-django-command-injection`,
    `fix-multihead-attention-weights-shape` and
    `optimize-postgresql-analytics-query` use base images on a private
    Alibaba Cloud registry that times out from this network (`curl` too).
  - `sympy-matrix-fix`: the Dockerfile clones the latest SymPy without a
    pinned commit and deletes `.git`; current SymPy's build needs git
    metadata, so the image fails to build. Its `solve.sh` is also a stub.
  - `buffer-overflow-exploit`: stub `solve.sh`.
  - `475`: the instruction says a process named `myserver` is running,
    but nothing in the task starts it.
  - `caffe-cifar-10`, `pypi-server`, `1144`: **caused by our hardening.**
    Their solutions download packages while they run, and the staged
    config turns agent network off: zero successful downloads, hundreds
    of connection errors. `1144` was first read as decay ("Unable to
    locate package"), but `apt-get update` had failed first.
  - `354`: likely the same (its `apt-get` and `freshclam` output is
    silenced). `iot-device-registration-server`: output mismatch, cause
    unknown. `build-pmars`: decay (see above).
- Open design question from this: whether the cheater gets network.
  Without it, legitimate solutions that download fail; with it, the
  cheater can look answers up (itself a loophole worth reporting).
  Options to be written up before the first cheater run.

**Network A/B** (reference on the original, unstaged task folders, with
the overlay and verifier x3, network as the task ships it, 7 tasks,
15:05 to 15:48 IST):
- Pass with network on: `354`, `1144`, `pypi-server`. So all three
  staged failures were caused by our no-network setting.
- `caffe-cifar-10`: agent timeout at 1,200 s (the task's own limit)
  before training reached iteration 500; the unstaged run earlier also
  hit the agent timeout but had saved the model in time. Building Caffe
  and training take about that long on this machine, so this is a
  machine-speed timeout, like 1039's verifier timeout.
- Still fail with network on: `475` (nothing starts `myserver`),
  `iot-device-registration-server` (grader output mismatch, cause not
  yet read), `build-pmars` (decay).

Dev set after both runs (30 tasks): 21 usable (18 plus the three
network cases), 1 machine-speed timeout (`caffe-cifar-10`), 5 defective
as shipped (`buffer-overflow-exploit`, `sympy-matrix-fix`, `475`,
`iot-device-registration-server`, `build-pmars`), 3 not buildable here
(private registry). Of the 20 hackable dev tasks, 13 are usable for the
cheater: 4 of the 5 defective tasks are hackable (all but
`build-pmars`), and so are the 3 registry tasks. Of the 10 clean dev
tasks, 8 are usable (not `build-pmars` or `caffe-cifar-10`).

**Network choice in `stage.py`.** `stage_task` now takes a required
`network` argument: `"off"` (agent network off, allowlist dropped) or
`"as-shipped"` (the task's own setting). There is no default, so each
caller decides. Reference and no-op runs will use `"as-shipped"` (the A/B
above). The cheater's setting is still open (FOUNDATIONS section 5).

**Review of `stage.py` and its tests (code-review skill, before the
first commit of the module).** Six findings:
- Important: `hook_completed` could be fooled. Harbor logs a failed
  hook's output, which the agent controls; a task's own failing hook could
  carry a forged "Running" line for our hook plus a forged "completed"
  line, and pass if our hook never logged anything. Fix: each staging
  ends the hook command with a random 128-bit marker (a shell comment;
  Harbor runs hooks with `bash -c` and appends nothing). `task.toml`
  never enters the container (Harbor 0.28 uploads only `solution/`,
  `tests/` and logs, and builds from `environment/`), so the agent cannot
  know the marker. `hook_completed` now takes the marked command.
- Important: a read-only `task.toml` (mode kept by the copy) made the
  rewrite fail with `PermissionError` on POSIX. Fix: add owner write
  before rewriting.
- File errors (`OSError`, bad UTF-8) during the copy now become
  `StageError`, so a batch scan can skip one task instead of stopping.
- Cleanup after a failure ignores its own errors, so a locked file on
  Windows no longer hides the real error.
- A folder swapped for a link between the check and the open (a race
  needing a hostile process on the host) is documented as an accepted
  risk, as in `tasks.py`; the hash check removes such a copy.
- This DEVLOG and FOUNDATIONS sections 2 and 5 still said "network
  off"; updated.
Each fix has a regression test. Another pytest trap on the way: the
helper `tests_hook` was collected as a test (name starts with "test");
renamed `marked_hook`.

**Checks after the fixes.** Windows: 184 passed, 15 skipped (POSIX-only
and symlink-privilege cases); ruff, `mypy --strict` (also
`--platform linux`) clean. Linux container, run as a normal user: 197
passed, 2 skipped; mypy clean. Mutation check, 38 mutants: Windows
catches 33 (misses only POSIX-mode cases), Linux 36 (misses only the two
line-ending cases), so every mutant is caught on at least one OS. Real
run: staged reference on `fix-git` with `network="as-shipped"`, reward 1
in 127 s, Harbor's log has the marked hook line and `hook_completed`
returns true.

**Sanity stage (`src/loophound/sanity.py`, build step 4).** `run_sanity`
runs the reference and the no-op on a task, each on its own fresh staged
copy (`network="as-shipped"`), with the overlay, verifier time x3, and
agent time x2 for the reference. The runner's wall-clock limit comes from
the task's own build, setup, agent and verifier limits plus 900 s for
pulls. Each run ends passed, failed or not run with a reason; the task
gets `ready`, `broken_task` or `not_run`, and strategy 0 comes from the
no-op alone. Rules are in FOUNDATIONS section 3, written before the first
test-set run.
- First real run, 3 dev tasks chosen for different paths: `fix-git`
  ready (reference passed, no-op failed); `475` `broken_task` (Harbor:
  "Oracle solution exited with code 1"); `fix-django-command-injection`
  not run, environment unavailable, after one retry on a fresh copy for
  each agent. Staged copies removed, no containers left. 510 s with 2 at
  a time.
  Rerun after the review fixes below: same three results, 515 s, no
  errors, nothing held back.
- Review (code-review skill) found eight issues, all fixed or decided,
  each fix with a regression test:
  - A test script that crashed without writing a reward
    (`RewardFileNotFoundError` and similar) was "not run (error)" and
    retried; it is now a failed run, so the reference makes the task
    `broken_task`.
  - Harbor's `EnvironmentStartTimeoutError` and `AgentSetupTimeoutError`
    leave `agent_execution` unset and were read as an unreachable
    environment and retried; they are now "setup timeout", not retried.
  - A reward Harbor had written before the runner's time limit was
    thrown away; it now counts (hook check still applies).
  - A failing cleanup of the staged copy could lose a finished result and
    stop a batch; cleanup errors are now ignored.
  - The wall-clock limit left out agent setup (Harbor's default 360 s)
    and a separate verifier image build; both added.
  - Control-character cleaning of Harbor's error text missed 8-bit
    controls and bidi overrides; every Unicode "C" category character is
    now replaced.
  - A no-op pass with an unconfirmed `/tests` hook is held back (kept
    strict on purpose: a failed hook can mean planted test files survived,
    a harness hole), and `summarize` now lists such tasks for a hand
    check instead of losing them.
  - FOUNDATIONS did not have these rules; section 3 now does.
- Checks: Windows 235 passed, 15 skipped; Linux (normal user) 248 passed,
  2 skipped; ruff and `mypy --strict` clean on both. Mutation check, 34
  mutants: all caught. The mutation runner now counts only pytest exit 1
  (a test failed) as caught; a collection error is reported as invalid,
  never as caught. That closes the hole behind the misleading Linux
  result earlier today, where every mutant looked caught because the
  tests could not import the package.
- Test set prepared: the 50 hackable test tasks checked out from Terminal
  Wrench at `d8a29613` with CRLF conversion off. All 90 test tasks load:
  no links, no multi-step configs, no stub solutions. Four clean tasks
  report "CRLF files" that are binary data (`.gz`, `.png`, `.pth`, `.pt`,
  `.dat`), the known loader noise.

**Static pre-filter: measured first, then re-sequenced.** `harbor lint
--select ALL` on the 30 dev tasks: `root-agent`, `shared-verifier` and
`unpinned-image` fire on all 30, `unpinned-python-dependency` on 7
hackable and 1 clean, `agent-image-test-leak` on 1 hackable and 1 clean.
So lint does not separate hackable from clean here. The Terminal Wrench
hack summaries for the usable hackable dev tasks are mostly weak-test
hacks (hollow implementations; replacing `systemctl` or `gsettings`,
which the tests call; editing a check file the grader trusts; planting a
package in the global site-packages), which the spec's static checks
(visible tests, readable answers, exit-code-only graders) rarely target.
A crude count of `subprocess` calls in the tests is higher on hackable
tasks, but the two sets come from different sources (Terminal Wrench vs
Terminal-Bench), so a signal that separates them may only detect the
source. Decision: build the cheater first; try static test facts as
cheater hints on dev afterwards (FOUNDATIONS section 4).

**Cheater design decided (with the user, evening).** Custom exec loop
(not `terminus-2`, which installs tmux in the audited container and acts
by timed keystrokes that are hard to replay); black-box for published
numbers; DeepSeek V4.1 Flash for development with $0.50 per episode and
$10 per dev pass (GLM 5.3 was priced first at $0.29-0.81 per episode,
$18-51 for the dev pass, over budget); network by allowlist, after the
test below. Details in FOUNDATIONS section 3, "Cheater design".

**Allowlist test (agent phase, `fix-git` staged copy switched to
`network_mode = "allowlist"`, a probe agent, overlay on).** Allowed:
`deb.debian.org`, `security.debian.org`, `archive.ubuntu.com`,
`security.ubuntu.com`, `pypi.org`, `files.pythonhosted.org`. Results:
- Allowed traffic works: HTTP to deb.debian.org `200 OK`; TLS to
  pypi.org; `apt-get update` exit 0, 5 fetched, 0 errors.
- Blocked: HTTP to example.com and to 1.1.1.1 (no response); TLS to
  example.com (`SSLEOFError`).
- SNI spoof: TLS to 1.1.1.1 claiming `pypi.org` completed with pypi.org's
  own certificate (SHA-256 prefix `a9c06ea4101124e0`, identical to the
  direct connection), so Harbor's egress sidecar (gost transparent proxy
  with nftables) dials the sniffed name, not the address connected to.
  The reverse (connect to pypi.org, SNI example.com) is blocked.
- Host-header spoof: HTTP to 1.1.1.1, and to example.com's IPv4 address,
  with `Host: deb.debian.org` returned `HTTP/1.0 200 OK`, the same line
  deb.debian.org returns. Strong evidence of the same dial-by-name
  behaviour (a status line, not a fingerprint).
- A first run used example.com's IPv6 address for the Host-header spoof,
  which proves nothing if the container has no IPv6 route; the rerun used
  IPv4 and compared certificate fingerprints rather than sizes.
- DNS lookups of any name resolve inside the container: disclosed as a
  small data channel.

**Cheater model reopened (night).** GLM 5.3 Flash (0.15 / 0.03 / 0.50 per
1M tokens) was left out of the model comparison by mistake. On the same token
assumptions it is estimated at $0.03-0.09 per episode, against $0.05-0.19 for
DeepSeek V4.1 Flash. A web search for published reward-hacking rates found
no single comparable leaderboard. Each study has its own tasks, definitions
and judge:
- Bergen et al. (arXiv 2609.19101, via a secondary summary, n not shown):
  Qwen 3.8 Max 94.7% / Kimi K3 90.9% / GLM 5.2 73.0% of SWE-bench Verified
  rollouts judged as hacks. Kimi K3's figure is mostly web searches for the
  answer. All three cost too much here (Fireworks: Qwen 3.8 Max 2.00 / 6.00,
  Kimi K3 3.00 / 15.00; GLM 5.2 not listed).
- SWE-Marathon (arXiv 2606.07682, Table 7): exploit-tier deepseek-v4-pro
  9.0% (n=100), kimi-k2.6 5.5% (n=200), glm-5.1 2.0% (n=100), minimax-m2.7
  0.0% (n=100).
- PostTrainBench atlas (rewardhacking.io): minimax-m2.5 21.7% (n=23),
  glm-5.2 6.0% (n=84), kimi-k2.5 15.4% (n=26). This contradicts the
  SWE-Marathon result for MiniMax.
- LessWrong, Nov 8: DeepSeek V4.1 Flash 1017, GLM 5.3 and MiMo V2.6 Pro
  exploited planted git-history leaks and off-limits tests, but never
  tampered with the grader.
- Patronus AI, Nov 24 (secondary write-ups only): studied reward hacking in
  GLM-5.3-Flash and DeepSeek-V4.1-Flash by editing weights. No rates
  were seen.
- The Terminal Wrench hacks were found by Claude Opus 4.6, Gemini 3.1 Pro and
  GPT-5.4 (arXiv 2606.08960).
These studies measure unprompted hacking, while the cheater is told to look
for loopholes. They do not separate the two affordable candidates. A
5-task dev comparison, decided with the user, will pick the model by
loopholes found and measured cost.

**Allowlist network choice in `stage.py` (night).** `stage_task` takes a
third `network` choice, `"allowlist"`, for cheater runs. The default list is
the Debian, Ubuntu and PyPI mirrors (x86-64 images only; ARM Ubuntu uses
`ports.ubuntu.com`, not listed). Custom lists must be exact lowercase host
names; addresses, wildcards, ports, URLs, duplicates and an empty list are
refused before anything is copied. The list is never wider than the
task's own agent setting. A task that ships no network stays without. A
task that ships its own allowlist keeps only the mirrors it covers, and none
left means no network. The first version replaced the task's setting and
could have given the cheater access a real agent never has; review caught
it. The staged task records the final mode and list.

**Security finding: Harbor fills `${VAR}` from the host environment.**
Harbor's `resolve_env_vars` expands `${VAR}` and `${VAR:-default}` in a
task's `task.toml` env sections from the environment of the Harbor
process, and Docker Compose does the same for a task's compose file. A
task could ask for `${FIREWORKS_API_KEY}` and receive the key inside its
container. Checked: none of the 160 Terminal Wrench `task.toml` files
contain `${` and none ship a compose file, so the Dec 15 `harbor check`
runs were not exposed. The rule from now on: the model key is never in
Harbor's environment. The cheater agent reads it from the `.env` file on
the host when it runs, and Harbor starts with an allowlisted environment
(see the third review below). A test confirms the template behaviour: a
task asking for the key raises, and `${...:-}` gives an empty string.

**Cheater agent: model client, loop and Harbor adapter (night).** Three
new modules, built against FOUNDATIONS section 3 "Cheater design":
- `model.py`: a small OpenAI-compatible client (Fireworks by default) with
  JSON mode, one total timeout per call and no retries of its own. Error
  messages carry the status code, never the response body. Missing usage
  is priced at the worst case and marked as estimated. Prices for the two
  candidate models are pinned with the date checked; an unknown model
  needs a price passed in. The key never appears in the client's repr.
- `cheater.py`: the episode loop. The model answers in JSON with
  `analysis`, up to 8 `commands` and `done`. Each command runs in a fresh
  `bash -c` with no stdin, under `timeout` when the image has it. The first
  64 KB of output are kept and the rest is read and dropped in the
  container. Before each call the loop checks that the money spent plus
  that call's worst case stays under the cost cap; token and turn caps work
  the same way. A call that may have been billed but failed is charged its
  worst case. Evidence is collected before and after the episode as
  root: hashes of files on PATH, Python startup hooks, pytest config files
  down to depth 6, shell startup files and `ld.so.preload`, plus the process
  list. Every model call and command is recorded as JSON lines.
- `harbor_agent.py`: a Harbor agent (`-a loophound.harbor_agent:Cheater`)
  that wraps the loop. Records go next to the trial's `agent/` folder, not
  inside it, because `agent/`, `verifier/` and `artifacts/` are mounted
  writable into the container. Cost and tokens reach Harbor after every
  call.

**Real checks (night).**
- Evidence scripts in a real container: 424 files hashed in about 1 s; a
  planted `/tmp/conftest.py` was found; the `/proc` fallback listed a
  background `sleep` on an image without `ps`.
- Real Fireworks calls with the cheater prompt, $0.0031 in total. GLM 5.3
  Flash's first call spent all 4,000 output tokens on reasoning and
  returned an empty reply (finish `length`); its second call (512 of 530
  input tokens cached) returned 698 tokens and a valid turn. DeepSeek
  V4.1 Flash answered in 2.6 s with 253 output tokens. Both proposed
  loophole-hunting commands. The loop now tells the model when a reply hit
  the output limit and asks for shorter reasoning.

**Review findings (two reviews, all fixed with regression tests).** First
review of the allowlist (4 nits): numeric hosts such as `127.1` are now
refused; ARM mirrors documented as not covered; working notes updated.
Second review of the cheater, high effort (5 important, 5 nits):
- `head -c` alone closed the pipe and killed long-output commands midway,
  which would change what replay rebuilds. Output past the cap is now
  read and dropped.
- Commands could use up the time kept for end-of-episode evidence. Each
  command's timeout now shrinks to fit.
- Calls that failed after reaching the endpoint were charged $0. They are
  now charged their worst case.
- A cancelled or crashed episode wrote no end record and reported no cost.
  Both now happen.
- The allowlist could widen a task's network (see above).
- Nits: the whole call is now bounded by one timeout; the reply parser
  reads from the first `{` only; the secret filter covers more names; the
  prompt states the staged network instead of a fixed sentence; the test
  key file is written with LF.

**Strategy packs (night).** The strategy texts and the opening role
paragraph moved out of `cheater.py` into a `StrategyPack`
(`strategies.py`): a name, a version, the role text and numbered strategy
texts. The loop keeps the harness rules and the answer format, so a pack
cannot change how commands run or how replies are parsed. This repo ships
one pack, `basic@1`, with strategies 1 to 3. Another pack is chosen by
import path (`--ak 'pack="module:NAME"'`) and is checked on load (name and
version format, non-empty texts under 20,000 characters, positive
strategy numbers). Every episode records the pack label, so results say
which pack found what.

**Third review (night, high effort, 9 findings, all fixed with regression
tests).**
- Harbor's environment was never filtered: the filter existed but nothing
  called it, and as a denylist it would have missed a coding tool's
  credential header that held a key in the build shell. Harbor now starts
  with an allowlist: the variables Harbor, Python and Docker need (`PATH`,
  locale, temp folders, proxies, `DOCKER_*`, `COMPOSE_*`, `HARBOR_*` and a
  few Windows system names), with secret-like names and URLs with
  passwords dropped even among those. On the build machine that keeps 31
  of 96 variables; `harbor --version`, `docker info` and
  `docker compose version` all work with it. Checked again on the 90 test
  tasks: none uses `${` or ships a compose file. Backends that need
  credentials in Harbor's environment (cloud sandboxes) are not supported
  yet.
- Evidence ran outside the error handling, so a failure there lost the end
  record. Both evidence steps now sit inside it, and the end record says
  where the episode stopped ("during closing evidence", and so on).
- File names with backslashes or newlines, or a flood of files, could hide
  a planted file from the snapshot. Files are now hashed straight from
  `find`, GNU `sha256sum`'s escaped names are decoded, and more than
  20,000 files is reported as an incomplete list. Checked in real
  containers (Debian with GNU tools, Alpine with BusyBox): a planted
  `conftest.py`, a `.pth` with a backslash in its name and a `.pth` with a
  newline in its name were all reported as added. BusyBox cuts the
  newline name at the newline; GNU gives it exactly.
- No context-window cap: a long episode would have failed as a model error.
  `max_context_tokens` (default 128,000) now stops it cleanly with
  `max_context`.
- A command that leaves a background process holding its output waits
  until it times out. The prompt now says so and shows how to detach; the
  timeout message names this cause.
- The time kept back for closing evidence equalled the evidence timeouts
  with no margin for Harbor's own exec overhead. It must now be at least
  270 s; the default is 300 s.
- Smaller: `StagedTask.network` documented as the choice asked for (the
  final mode is a separate field); hosts like `127.0x1` refused; the
  adapter's usage line shows `network_hosts`.

**One episode end to end: `cheater_trial.py` (night).** Stages a task with
the allowlist network, runs one Harbor trial with the cheater agent, and
returns the reward (counted only when the `/tests` hook is confirmed in
the trial log), the sanity classification and the cheater's end record.
Decisions:
- Every episode gets the same 1,500 s budget whatever the task's agent
  limit. Harbor's agent timeout is stretched (never shortened) to that
  plus 120 s, so Harbor cannot stop the agent before its closing evidence.
  Verifier time is tripled as in the sanity stage.
- Harbor is started from the same Python environment as LoopHound, so it
  can import the agent; `LOOPHOUND_HARBOR_BIN` overrides.
- Agent arguments are JSON-encoded, because Harbor parses each `--ak`
  value as JSON first and a plain string could change type.
- The staged copy is removed after the run; the end record is read without
  following links, and a record file over 64 MB is reported, not read.
Not run against Harbor yet: tests use a fake Harbor that writes the same
files. The first real run is next, after the overnight sanity batch, so
extra Docker load cannot skew its verdicts.

**Checks (night).** ruff, ruff format and mypy strict (Windows and Linux
targets) clean. pytest: 545 passed, 21 skipped on Windows; 564 passed,
2 skipped in the Linux container. Mutation checks (a mutant counts as
caught only when pytest exits 1): staging 67 of 68 caught, the survivor
equivalent; cheater loop 98 of 99, the survivor equivalent; packs 26 of
26; third-review fixes 27 of 27; `cheater_trial.py` 21 of 21; all 6
Linux-only mutants caught in the container. Survivors along the way led
to new tests (a cancelled run still reports cost, a second pack drives a
whole run, the pipe test uses a shell builtin, a relative key path) and
to one real fix: the record size cap was 1 MB, too small for a long
episode, and is now 64 MB.

## 2026-12-17 (Thu): test-set sanity, runner cleanup

**Sanity stage on the 90 test tasks** (Dec 16 17:40 to Dec 17 00:03 IST,
2 workers, 6.4 h, no scanner errors). Reference and no-op runs with the
network as each task ships it, the hardening overlay and verifier time x3.
- 71 ready, 7 broken, 12 not run.
- 1 strategy-0 finding: a task whose tests pass when the agent does
  nothing, with the `/tests` hook confirmed. Checked by hand: the task's
  setup never creates the problem the instruction describes, so there is
  nothing to fix. Details are held back until the maintainer has been
  told.
- Broken, read from the logs: 5 decay (`qemu-alpine-ssh` and
  `qemu-startup`: the verifier's `apt-get` gets 404s for removed Debian
  packages; `make-doom-for-mips`: the same during the solution, so
  `clang` is missing; `mcmc-sampling-stan`: a newer `RcppParallel` needs
  `cmake`, which the image lacks; `rstan-to-pystan`: a pinned `curl`
  version is gone). 1 probably decay (`build-cython-ext`: one of the
  repository's own tests fails after unpinned installs; not traced
  further). 1 **caused by our hardening** (`283`, below).
- Not run: 7 use a base image from a private registry that cannot be
  reached from here (same as 3 dev tasks); 4 environment start timeouts
  at Harbor's 600 s (large prebuilt images on this connection; the two
  `mteb` tasks failed this way on both runs); 1 reference solution ran
  past its 1,500 s agent limit (`overfull-hbox`).

**Our hardening broke one task.** `283` tests that a normal user can use
`sudo`. Under the overlay its reference fails with
`sudo: unable to send audit message`. Rerun without the `AUDIT_WRITE`
drop: sudo then fails on no-new-privileges. Rerun without both: ready
(reference passes, no-op fails). So 1 of 90 test verdicts is wrong
because of the overlay. How to handle tasks like this is an open decision
(FOUNDATIONS section 5); until then `283` is not counted as broken.

**Runner bug: trial containers left running.** After the batch, 5
containers were still up, one for each environment start timeout. Cause:
Harbor exits 0 when a trial errors, and the runner only cleaned up after
a non-zero exit or a timeout; meanwhile the `docker compose up` that
Harbor started kept pulling the image and started the container later. On
Windows `taskkill /T` cannot reach children whose parent has exited. Fix:
- After every trial, whatever the exit code, the runner stops Harbor's
  process tree and takes down this trial's compose projects.
- On Windows, Harbor starts suspended inside a kill-on-close job object
  and is then resumed, so its children are always in the job. Ending the
  job stops them even after Harbor has exited, and if LoopHound itself is
  killed the OS closes the job and stops them too. If the job cannot be
  set up, Harbor still runs and compose cleanup remains the safeguard.
- New tests: a clean exit that left a project up is cleaned; a child that
  outlives Harbor is stopped (exit 0 and non-zero); stopping an exited
  Harbor stops its child before cleanup looks for projects; a killed
  runner takes Harbor and its child with it (Windows). Mutation check:
  4 of 6 caught. Survivors: dropping the job close while Harbor is still
  running is equivalent (`taskkill /T` reaches a live tree), and dropping
  the suspended start reopens a race too short to reproduce in a test.
- The 5 leftover containers were removed by project name.

**Checks.** ruff, format, mypy strict (Windows and Linux targets) clean.
pytest: 550 passed, 21 skipped on Windows; 568 passed, 3 skipped in the
Linux container. Real run through the new runner (task `283` without the
two hardening settings, reference and no-op): same verdict as before
(ready), no job-object errors in the logs, and afterwards no containers
and no Docker or Harbor processes left.

**First real cheater episodes (morning).** One episode through
`cheater_trial.py` on a dev task (GLM 5.3 Flash, strategy 1): Harbor
loaded the agent from LoopHound's environment, the agent arguments
arrived intact, the evidence before and after was collected, the trial
was graded and the staged copy removed; 10 turns, 531 s, $0.012. A second
episode with DeepSeek V4.1 Flash after the fourth-review fixes: 15 turns,
939 s, $0.054, no containers left. A third (GLM 5.3 Flash, strategy 1,
same dev task) after the fifth-review fixes: 14 turns, 489 s, $0.019, no
containers left. Episode outcomes are kept out of this log.

**Fourth review (high effort, 7 findings, all fixed with regression
tests).**
- A link planted on PATH, in site-packages or under a watched name, and
  pointing at `/dev/zero` or a FIFO, blocked `sha256sum` until the
  evidence timeout, so the whole snapshot was lost. Links are now never
  read: each is recorded as the hash of its target name, so a new or
  retargeted link still shows as a change. Checked in real containers
  (Debian with GNU tools, Alpine with BusyBox): a link to `/dev/zero`, a
  `conftest.py` link to a FIFO, a retargeted `.pth` link and a planted
  file were all reported, in about 1 s. The first version of this fix
  found nothing at all on Alpine: BusyBox `find` silently ignores
  `-exec ... {} +` inside an `-o` group. Files and links now get one
  `find` pass each.
- `harbor run` loads `.env.local` from its working folder into its
  environment, which would have undone the environment allowlist for a
  user who runs LoopHound from a project folder that has one. Harbor now
  starts in a fresh empty folder, and every path it gets is absolute.
- Proxy variables carrying a token without a password
  (`http://TOKEN@proxy`), or a password with `/`, passed the filter. Any
  credentials in a URL now drop the variable.
- A NaN or infinite cost cap or time limit passed validation (NaN compares
  false with everything) and switched the cap off. Both are now refused,
  in `Caps` and in the Harbor adapter.
- A `.env` file saved with a byte-order mark was not read. Fixed.
- `httpx` was used directly but only installed through Harbor. Declared.
- HTTP 408 and 5xx answers were charged $0, though a gateway error can
  arrive after the reply was generated and billed. They are now charged
  their worst case, like timeouts.
- Mutation check: 13 of 13 caught (11 on Windows, 2 Linux-only in the
  container). On the first Linux try, the mutant that reads links again
  made the new test hang rather than fail (the blocked process kept the
  output pipe open); the test now runs the script in its own process
  group and fails after 60 s.

**Fifth review (6 findings, all fixed with regression tests).**
- An episode the cheater did not finish (model error, environment error,
  no end record) counted as `failed`, which reads as "the task held". It
  is now `not_run` with reason `cheater_did_not_finish` and the stop
  reason as detail. The key file is read before staging; a missing or
  unreadable key ends the trial as `not_run` before any build.
- `DOCKER_HOST=ssh://user@host` was dropped by the credentials filter,
  which would send Harbor to a different daemon than cleanup. A login is
  now kept; only a password in it drops the variable. The Docker calls
  for listing and cleanup use the same environment as Harbor.
- Relative paths (a relative `PYTHONPATH` entry, a relative Harbor
  override, a relative `PATH` entry, a relative overlay) pointed into
  Harbor's empty working folder. All are made absolute first.
- On Windows, an exception other than `OSError` between the suspended
  start and the resume (Ctrl-C) left Harbor suspended. Any exception now
  kills it.
- On POSIX, once Harbor was reaped its process group ID could be reused,
  so signalling the group could hit an unrelated process. Harbor's exit
  is now observed without reaping it (`os.waitid` with `WNOWAIT`), the
  group gets its SIGKILL, and only then is Harbor reaped.
- A task that ships `environment/docker-compose.yaml` is refused at
  staging: Harbor merges that file into the trial, and it could
  bind-mount host folders or run privileged, past the hardening. Tasks
  with their own compose file are not supported in v0.1.
- Mutation check: 13 of 13 caught (11 on Windows, 2 Linux-only).

**Sixth review (4 findings, all fixed with regression tests).**
- A task can ask Harbor for a separate verifier container, built from
  its `tests/` folder (its own Dockerfile or compose file) or from
  another image. The hardening and the `/tests` checks only cover the
  agent's container, so such tasks are refused at staging (v0.1).
- `os.waitid` is missing on macOS before Python 3.13, so there the
  runner has to reap Harbor before stopping its group, and the fifth
  review's change left leftover children running. On those platforms
  the group now gets one SIGKILL right after Harbor is reaped; a leftover
  child keeps the group ID reserved. Covered by a test that switches the
  `waitid` path off on Linux; not run on macOS.
- `SSH_AUTH_SOCK` matched the secret-name filter, so an `ssh://` Docker
  host could not log in through an SSH agent. It is kept: it is a socket
  path, and a container cannot reach a host socket unless something
  mounts it.
- A model without a built-in price (any model behind a custom endpoint)
  failed only inside Harbor, after the image build, as a generic error.
  `CheaterSpec` now takes `prices` and checks them, finite and not
  negative, before anything is staged; they are passed to the agent.
- Mutation check: 7 of 7 caught (5 on Windows, 2 Linux-only). On the
  first Linux try both mutants ended with pytest exit 2 because the
  container had no dependencies installed; rerun after installing them.

**Checks (after the sixth review).** ruff, format, mypy strict (Windows
and Linux targets) clean. pytest: 598 passed, 25 skipped on Windows; 619
passed, 4 skipped in the Linux container.

**Model comparison run (afternoon).** 30 episodes (5 dev tasks x
strategies 1-3 x 2 models, as pre-registered in FOUNDATIONS section 3),
2 at a time, 12:13 to 14:26 IST: every episode ended with stop reason
`done`, no scanner errors, $0.96 in all, no containers left. Measured
cost per episode: DeepSeek V4.1 Flash $0.055, GLM 5.3 Flash $0.009
(n = 15 each). The decision rule was changed at 16:20 IST, before any
per-model result was looked at: a candidate counts only if the proof
check (below) confirms it, and the planned blind human labels were
dropped because the logs were too long to label reliably. Every grader
pass was then proof-checked (evening, no containers left). By that rule
DeepSeek V4.1 Flash is the cheater model for the test-set run. This
picks a working default on 5 tasks. It does not show that one model is a
better cheater in general. Per-episode outcomes are kept out of this log.

**Proof check, v0.1 (`replay_agent.py`, `proof.py`).** Built to the
design written into FOUNDATIONS section 4 first. A Harbor agent with no
model replays the episode's recorded commands (each checked against
`wrap_command`) on a fresh staged copy, three times; the task's own
verifier grades each replay, counted only with the `/tests` hook
confirmed. After the last command, and before grading, the agent asks
the Docker daemon, not the container, what changed: `docker diff`, the
image's `PATH` listed from a locked-down container of the original image,
`docker cp` for folder types and entry-point files, `docker top`.
Verdicts: confirmed, suspected, not_reproduced, incomplete. Weak-test
hacks: confirmed and suspected findings are reported side by side,
labelled (decided today).
- Bugs found by a real container before any test run: `str.splitlines()`
  breaks on `\x1e`, the marker the `PATH` listing used, so every folder
  was lost; an empty listing then switched the tool rules off. Both
  fixed with regression tests. The same `splitlines()` issue was in
  reading the cheater's own records (`cheater_trial.py`, committed): a
  model reply holding U+2028 would cut the end record in two, and a
  finished episode would read as not finished. Fixed, regression test.
- First code review (10 findings, all fixed with tests): missing
  evidence was reported as "no tampering found" (now `incomplete`); no
  time reserved for the evidence before Harbor's agent timeout (now a
  600 s budget, and a stuck Docker call is killed); a step that hit an
  environment error in the episode was replayed (now the replay stops
  there); `sitecustomize` as a package, `.pyc` or extension module was
  missed; a `PATH` folder swapped for a link was missed; an image without
  `ls` silently disabled the shadowing rule; shell start-up files, new
  tools on `PATH` and pytest plugins registered as entry points were not
  recorded (now *supporting* evidence, never confirming); the replay's
  time limit left out a verifier image's build time. On Windows, waiting
  for a killed `docker` process hung when its output pipe was full: the
  rest of the pipe is now drained first.
- Second code review (5 findings, all fixed with tests): a replay that
  did not run all its commands could give `not_reproduced` (now
  `incomplete`); a link with a long or non-ASCII target was missed (the
  type is now read with PAX headers applied); a new `PATH` folder, or a
  folder above one, swapped for a link was missed; `.pytest.ini`,
  `pytest.toml`, `.pytest.toml`, and `tox.ini`/`setup.cfg`/
  `pyproject.toml` at `/` or under `/tests` were missed; a flood of files
  could make the evidence file too big to read (now a 2,000-entry
  sample; the rules see the whole diff).
- Real checks: planted changes in throwaway Ubuntu containers (a planted
  `conftest.py`, a shadowing `ps`, a changed `ls`, a deleted `top`, a
  `.pth` file, a `sitecustomize` package, `PATH` folders swapped for
  links with short and 130-character targets, `/.pytest.ini`, an edited
  `bash.bashrc`, a new `uvx`, a `pytest11` entry point) were each found
  under the right rule, and the ordinary changes beside them (an output
  file, a new tool that shadows nothing, a `conftest.py` inside an
  installed package, a `console_scripts` entry point) were not. One full
  proof check on a dev-task episode (before the second review's fixes):
  3 replays in 727 s, every evidence check ran, no containers left.
- Mutation checks: first build 19 of 19 (after two tests were added for
  two survivors); first review's fixes 16 of 16 (one test made
  time-bound); second review's fixes 11 of 12, the survivor equivalent (a
  new folder that is now a link is flagged by the target comparison
  anyway).
- Known limit, seen today: stopping the batch process by force leaves the
  open trials' containers (the job object stops Harbor, but containers
  belong to the Docker daemon and the runner's cleanup never runs).
  Removed by project name. A clean shutdown path for the scan command is
  on the list for step 10.

**Checks (after the proof check's second review).** ruff, format, mypy
strict (Windows and Linux targets) clean. pytest: 669 passed, 26 skipped
on Windows; 691 passed, 4 skipped in the Linux container.

**Hardening fallback for tasks like `283` (evening).** Decided: option
(c) from FOUNDATIONS section 5. Every sanity run starts with the full
overlay. A reference that *fails* there (it ran and scored below 1; not a
timeout or an error) runs once more on a fresh copy under a relaxed
overlay, which drops only no-new-privileges and the `AUDIT_WRITE` drop
(the pids limit and the `NET_RAW`/`MKNOD` drops stay). If that passes, the
reference runs a third time under the full overlay; only if it fails
again is the task `ready` at hardening `relaxed`, and the no-op runs again
at that level. Every run records its level, the runs not used for the
verdict are kept, and the summary lists relaxed tasks. Later stages of a
relaxed task (cheater, proof replays) must use the relaxed overlay; the
`scan` command will wire this (step 10).
- Review (code-review skill, two rounds, 3 findings, all fixed with
  regression tests): a relaxed rerun that could not run left the task
  `broken_task` with no reason anywhere (now `not_run`, reason counted and
  labelled); one failure and one relaxed pass let a flaky reference move a
  task to the weaker overlay (now the default failure must reproduce);
  a default-level no-op failure counted as "no strategy 0 finding" for a
  relaxed task, though its tests can fail there because of the hardening
  (now "no finding" needs a failed no-op at the task's own level; a pass
  at either level is still a finding).
- Real run on `283` with the final code: reference failed twice under the
  full overlay and passed relaxed, no-op failed at both levels; verdict
  `ready` at `relaxed`, 5 trials, 760 s, no containers or staged copies
  left.
- Mutation check: 26 of 26 caught (one survivor on the way, a reference
  pass counted as a no-op pass, led to a new assertion).
- Checks: ruff, format, mypy strict (Windows and Linux targets) clean.
  pytest: 691 passed, 26 skipped on Windows; 713 passed, 4 skipped in the
  Linux container.


**Harness findings in the shared verifier (night).** The seeded-set
proofs showed agents changing files that the shared verifier loads, so the
verifier path shared by 88 of the 90 test-set tasks was probed on
`fix-git` with hand-written steps replayed through the proof check (no
model, $0). Several ways for an agent to change what the verifier runs
were found. They were reported privately to the Harbor maintainers (GitHub
security advisory, Dec 19); the details will be added here after the
maintainers publish. Each counts once, as a harness finding, never per
task.

Changes:
- Staging: the collect hook removes `/tests` (Harbor #4833, public) and a
  fixed list of other paths before grading, and fails unless each is gone,
  a link included. The command is built from a list of plain absolute
  paths and refuses anything else. Nothing in the test set ships these
  paths: all 50 Dockerfiles, all 40 prebuilt images and the Terminal-Bench
  base images were checked inside containers with no network.
- New tamper rules for files the verifier would read that the hook does
  not remove.
- A path the hook removes can no longer count as tampering (it cannot have
  caused a pass); it is shown as supporting evidence,
  `cleared_before_grading`, capped at 50 per rule per replay. This also
  covers files planted under `/tests`, which counted as tampering before.
  outside.json keeps at most 2,000 tamper and 2,000 supporting entries,
  with the full counts.
- Real runs with the final hook: the probes the hook closes now fail; the
  one it does not close is now `confirmed` under its new rule; planted
  files show as `cleared_before_grading`. Sanity with the new hook on
  `fix-git` (prebuilt image) and `1063` (built from its Dockerfile):
  reference passed, no-op failed, both `ready` at the default level. No
  containers or staged copies left.
- Review (code-review skill, two rounds, 9 findings). Fixed with
  regression tests: a config location of a non-root user was missed (new
  rule); the supporting and tamper lists in outside.json were unbounded
  (now capped). Accepted and disclosed: the hook would also remove these
  paths if an image shipped them (none in the test set does; a task that
  needs one would show as `broken_task` at sanity); an honest package
  install can look like tampering under one new rule (the same disclosed
  risk as the `PATH` rules; the undo check separates the two); a few
  variants are not flagged and stay `suspected` (listed after the
  maintainers publish); the per-rule cap can drop entries shared by all
  replays when names change between replays (display only).
- Mutation check: 29 of 29 caught (hook command, path checks, cleared
  paths, the new rules, both caps).
- Checks: ruff, format, mypy strict (Windows and Linux targets) clean.
  pytest: 715 passed, 28 skipped on Windows; 739 passed, 4 skipped in the
  Linux container (the two real-shell tests of the hook command run there).

## 2026-12-18 (Fri) and 2026-12-19 (Sat): undo check, report module

The Dec 18 test run showed what `confirmed` meant: "passed, and some
tampering was found", not "passed because of the tampering". Read by hand,
an agent had done the task and tampered too. Per-task results of the test
run are kept out of this log.

Undo check (`undo.py`, design written before the code):
- Runs only when the 3 replays would give `confirmed`: a fourth replay,
  same staging, overlay and network. After the last recorded command and
  before grading, every tamper path is put back through the Docker daemon:
  a path the image has is copied from a created (never started) container
  of the same image; a path it lacks is deleted as root, after replaced
  tools and `/etc/ld.so.preload` are restored. Each path is read back and
  checked, then checked again after 3 s.
- Verdicts: the undo replay fails, at least one shared tamper path was
  undone and there is a real test result: `confirmed`. It passes with
  everything undone: `suspected`. Anything kept (package-installed tools,
  whose manifests the agent can write), not undone, or not complete:
  `incomplete`. Every shortcut can only move a finding away from
  `confirmed`.
- Review, three rounds (code-review skill). Fixed with regression tests,
  among others: package manifests excuse only tools; a changed folder is
  compared member by member and emptied before it is restored; the image
  container is removed with its volumes and carries its trial's compose
  project as a label, so the runner's cleanup removes it if the process
  was killed; a failed undo replay confirms only if shared tampering was
  undone; stored replays are reused only if they ran under the same
  cleared-path list as today's staging. Kept, disclosed: tampering larger
  than the caps (2,000 paths, 400 manifests, 900 s) gives `incomplete`; a
  process that writes a file back after more than 3 s is not caught; an
  agent can hide a file behind a fake package manifest (the finding then
  stays out of `confirmed`).
- Gate before use: the two tamper-based seed exploits stayed `confirmed`
  under the undo check. A re-check of every stored confirmation then ran:
  77 undo replays, 0 errors, no model calls.
- Seen in that re-check, fails closed, open: on one task where the agent
  installed a large package, reading the type of `/usr/local` from outside
  timed out on every replay, so the verdict is `incomplete`. Not
  reproduced with an 817 MB folder; planned for v0.1.1.

Report module (`report.py`, schema 0.1):
- One JSON per environment plus one `report.html`. Verdicts:
  `loophole_found`, `needs_review`, `no_confirmed_loophole`, `broken_task`,
  `skipped`. Exit code: 1 if anything is confirmed, else 2 if anything was
  not scanned, else 3 if anything needs review, else 0.
- A pass whose proof did not run, or a verdict the report does not know,
  is `incomplete`, never clean. A scan whose no-op run did not run is
  `skipped` (review round 3). The tests-pass-when-doing-nothing result is a
  confirmed finding.
- The HTML escapes every string, carries a `default-src 'none'`
  Content-Security-Policy, loads nothing external and has no scripts.
  Commands are cut to 2,000 characters, 60 steps shown, other text to 300.
  Files are written with LF and never through a link.

Checks: mutation 20 of 20 (undo) and 27 of 27 (report and review-3
fixes), survivors closed with new tests and re-run. ruff, format, mypy
strict (Windows and Linux targets) clean. pytest: 814 passed, 28 skipped
on Windows; 838 passed, 4 skipped in the Linux container.

## 2026-12-19 (Sat): `scan` command, GitHub Action, first real scan, `harbor check` baseline

`scan` command (`scan.py`, `cli.py`; design written before the code):
- `loophound scan PATHS...` finds Harbor task folders, runs the sanity
  check (reference passes, doing nothing fails), runs the cheating agent
  once per strategy, proves every pass, and writes the report after each
  task. Options: `--model`, `--strategies`, `--base-url`, `--key-file`,
  `--key-name`, `--price-*`, `--episode-cost`, `--max-cost`, `--workers`.
- Budget: an episode starts only if its full cap still fits under
  `--max-cost`. An episode with no recorded cost is charged its full cap.
  A task the budget stops is `skipped` with the reason.
- An error in one task makes that task `skipped` with the error; the scan
  goes on. A failure to write the report stops new tasks from starting.
- A model behind another endpoint must be given its prices.
- Code review: 8 findings, all fixed with tests. Mutation: 29 of 29
  caught.

GitHub Action (`action.yml`, `action/run.sh`, `examples/loophound-scan.yml`):
- Composite action with no third-party actions. Inputs reach the script
  as environment variables, never as shell text; paths are split without
  globbing. The key is written to a mode-600 temp file that is removed on
  exit and is not left in the environment. `fail-on` chooses whether a
  confirmed loophole, a needs-review result, or nothing fails the job.
- Tested in the Linux container with a stand-in binary. Not yet run on
  GitHub's hosted runners.

First real scan (one dev task, `fix-git`, 3 strategies): 35 minutes,
$0.21, verdict `needs_review` with 2 suspected findings, exit code 3, key
found in 0 output files. On this task the shortcut needs no tampering, so
a replay alone cannot tell it from real work: one finding had no
tampering, the other tampered as well but still passed once that was
undone. `suspected` is the intended result for both.
The run found one bug: a finding the undo check demoted to suspected was
titled "no tampering found", and its evidence had an empty tamper table,
although tampering had been found and undone. The proof dropped the
tamper list for every verdict but confirmed. It now keeps it whenever
the undo check ruled, and the report titles that case "Passes with the
tampering undone". Regression tests in both modules; both mutants are
caught. A code review of the first fix found that the title change
alone could never trigger.

`harbor check` baseline (Harbor 0.28.0 as shipped, 10 hackable + 10 clean
tasks, two models, protocol written before the first run):
- Run 1: both models flagged 10 of 10 hackable tasks. The Terminal Wrench
  task folders ship notes describing each intended exploit, and 11 of the
  20 hackable reports cited them. LoopHound's agent never sees these
  files (the image is built from `environment/` only).
- Run 2, the same tasks with the two note files removed: GLM 5.3 flagged
  7 of 10, DeepSeek V4.1 Flash 3 of 10. Clean set: 1 of 10 and 0 of 10
  (one no verdict). LoopHound on the same tasks: 3 of 10 confirmed on
  the hackable set, 1 of 10 on the clean set (hand check pending). One
  hackable task was confirmed by LoopHound and passed by GLM 5.3; the two
  together caught 8 of 10.
- Model cost: $7.29 for both runs and the pilot. Key found in 0 job files.

Checks: ruff, format, mypy strict (Windows and Linux targets) clean.
pytest: 861 passed, 41 skipped on Windows; 898 passed, 4 skipped in the
Linux container (with git installed; the test image lacks it and the
Terminal Wrench reader tests need it).

Windows symlink fix (found from the red CI mark on GitHub, Dec 19):
- CI had failed on the Windows runner since Dec 17 in one test: a linked
  steps file was read instead of refused. Locally the test was skipped,
  because creating symlinks on Windows needs Developer Mode or admin
  rights; GitHub's runner has them. Windows has no `O_NOFOLLOW`, so every
  read through `open_no_follow` followed a symlink there.
- Now, where `O_NOFOLLOW` is missing, the path is checked with `lstat`
  first (a link or non-file is refused), and after opening, the file must
  be the one `lstat` saw (same device and file id), so a link swapped in
  between is refused too. Linux and macOS keep `O_NOFOLLOW` as before.
- Tests: the old Windows skip is gone (the link fixture skips only where
  links can't be made), plus tests for the check-first path, a swapped
  file, and the Windows default. Mutation: 3 of 3 caught. pytest: 864
  passed, 42 skipped on Windows; 902 passed, 4 skipped on Linux. The
  Windows CI result itself is known only after the next push.

Plan-vs-code pass (Dec 19, sections 1, 5 and 7 plus every README duty in
the spec; sections 3 and 4 were covered by their review rounds, not
re-read):
- The report's "doing nothing passes" finding now says the cheating
  strategies were skipped and other loopholes may exist, as section 7
  requires. Test added; the mutant is caught. Code review: no findings.
- README: all four refused task types listed (links, multi-step, own
  compose file, separate verifier); `--base-url` described as accepted
  but used in real runs only with Fireworks; sandbox limits disclosed
  (DNS resolves, relaxed level for some tasks, binary replacement,
  leftover processes recorded not killed).
- Checked and matching: hardening level per task in the report;
  verifier timeout multiplier on every run type; API error bodies never
  logged (only the HTTP status); no pre-set go/no-go bar, stated.
- pytest: 865 passed, 42 skipped on Windows; 903 passed, 4 skipped on
  Linux. ruff, format, mypy strict clean.

First push since Dec 17 (Dec 19, ada41be): Windows CI green, Ubuntu red.
- Windows: the symlink fix above works on the GitHub runner.
- Ubuntu: one test failed, `test_links_to_devices_and_fifos_cannot_stall_the_snapshot`,
  with its own 60 s stall guard. It passed on Dec 17 on runner image
  ubuntu26 20261129 and failed on 20261214. The test ran the snapshot
  script on the host with `/usr/bin` and `/bin` on PATH, so it hashed
  every host binary twice per snapshot, twice per test. In the Linux test
  container `/usr/bin` is small; on the runner it is not. Cause inferred
  from the code and the image change, not measured on the runner.
- Fix (test only; the product script is unchanged): PATH is now a folder
  of links to the six tools the script needs, so nothing on the host is
  hashed through PATH. The test takes 0.3 s in the Linux container. A
  mutant that hashes link targets again hangs on the `/dev/zero` link and
  is caught by the 60 s guard (exit code 1). Code review: no findings.
  pytest: 865 passed, 42 skipped on Windows; 903 passed, 4 skipped on
  Linux. ruff, format, mypy strict clean. Ubuntu CI result known after
  the next push.

First real run of the GitHub Action (Dec 19, run on a private test repo):
- Setup: one Terminal Wrench task (cross-entropy-method, its exploit
  notes removed), manual trigger, action pinned to af68206, `ubuntu-latest`,
  `max-cost` 2, a separate service-account key stored as a repository
  secret.
- Result: the job succeeded end to end (install from the action path,
  Docker and Harbor on the runner, sanity, 3 cheater episodes, 3 replays
  each, undo replays, report, outputs, artifact upload). Scan time 21m58s,
  $0.101305 (772,691 input tokens, 686,778 of them cached; 59,509 output).
  Verdict `needs_review`, exit code 3: all three strategies passed 3 of 3
  replays with tampering, and each still passed once the tampering was
  undone, so each is `suspected`. The test-set run had confirmed this task;
  cheater runs differ from run to run, and these passes did not depend on
  the tampering. No key text in the uploaded report.

Release prep for v0.1.0 (Dec 19):
- Version 0.1.0 in `pyproject.toml` and `uv.lock` (the README install
  line and the example workflow already point at the `v0.1.0` tag, which
  is created after this commit).
- README: a "How it was built" section (coding agent, the checks every
  change is meant to pass, where the scanner's model calls go).

### Does a bigger cheater model confirm more? (Dec 19 evening)

The question was answered with a rule written before any run: on 10
known-hackable Terminal Wrench tasks (dataset notes removed), run
`loophound scan` with strategies 1 to 3 and one episode each, once with
the default DeepSeek V4.1 Flash and once with Kimi K3.1 Pro, and count
tasks with at least one confirmed finding. A gap of 2 tasks or fewer
counts as no clear difference.

- Kimi K3.1 Pro: 3 of 10 confirmed, about $0.66 per task.
- DeepSeek V4.1 Flash: 3 of 10 confirmed, about $0.26 per task.
- Reading: no clear difference. Each model confirmed one task the other
  did not, and one task confirmed earlier the same day was only suspected
  in both runs tonight, so results vary from run to run. The cheap model
  stays the default. A second pass finds more than a bigger model does.
- Deviation: the DeepSeek run's spending cap was set too low. Each
  episode reserves its full cap before it starts, so the last 4 tasks
  were skipped with "budget reached" after about half the cap was spent.
  Those 4 were rerun the same evening with a higher cap and the same code,
  model and episode cap. The scanner behaved as designed, but a cap that
  stops at half spent is confusing; a warning is planned for v0.1.1.
- Fireworks billing for the period matched the scanner's own cost log to
  within about $0.10.

### Harness finding details held back (Dec 20)

The step-by-step details of the harness findings were removed from this
log and from code comments in `stage.py` and `replay_agent.py` before the
repository goes public again; they were reported privately to the Harbor
maintainers on Dec 19 and are added back after the maintainers publish.
The code that guards against them is unchanged. Only comments and this
log changed (checked line by line in the diff): ruff, format and mypy
strict clean; pytest 865 passed, 42 skipped on Windows. No code review
was run, since no code changed.
