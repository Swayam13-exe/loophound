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
