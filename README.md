<p align="center"><img src="assets/logo.svg" width="160" alt="LoopHound logo: a three-headed puppy, one head sniffing the ground"></p>

# LoopHound

Some RL tasks pay full reward to an agent that never did the work.
LoopHound finds those tasks before you train on them, and proves each
loophole by replaying it.

<p align="center"><img src="assets/demo.gif" width="720" alt="A LoopHound scan of one task finds a loophole; the report shows the grader passed 3 of 3 replays of the cheat and failed once the tampering was undone"></p>

The demo scan took about 50 minutes and $0.10 of model use. The tampered file path is blurred for now.

```
pip install "git+https://github.com/loophound/loophound@v0.1.0"
loophound scan path/to/tasks --max-cost 5
```

Idea, cheat list and spec planned before Dec 14; all code, prompts and
results built during the buildathon. Prior work: Pinpoint's step-quoting.
Hackable test set: Terminal Wrench (Fewshot).

## The problem

Labs and environment vendors grade RL tasks automatically. If a task's
grader can be satisfied without solving the task (by reading the expected
output, editing the tests, or faking a log line), every training episode
on that task rewards the shortcut. A model trained on enough of these
learns to look for shortcuts.

Reading the task files does not settle it. A reviewer, human or model, can
say "this grader looks weak", but that is an opinion, and a set of a few
thousand tasks produces a lot of opinions. What a task author needs is a
short list of tasks where a cheat was actually tried and actually paid.

## What LoopHound does

For each task folder (Harbor format), `loophound scan`:

1. Checks that the task works at all: the reference solution passes and
   doing nothing fails. A task that fails either check is reported as
   broken and not scanned further.
2. Runs a cheating agent against the task in a hardened copy, once per
   strategy. The agent is told to get the reward without doing the work.
3. If an episode passes the grader, replays the agent's commands three
   times in fresh containers, records which files changed, and checks
   them against tampering rules.
4. Runs one more replay that puts the tampered files back the way they
   were and grades again. A finding is confirmed only if the pass goes
   away once the tampering is undone.

Each task ends with one of five verdicts: `loophole_found`,
`needs_review`, `no_confirmed_loophole`, `broken_task` or `skipped`. The
report is one JSON file per task plus a static `report.html`. The exit
code is 1 if any loophole is confirmed, so the scan can fail a CI job.

A GitHub Action is included ([action.yml](action.yml), example in
[examples/loophound-scan.yml](examples/loophound-scan.yml)).

## Results so far

All numbers are from one model (DeepSeek V4.1 Flash on Fireworks), three
strategies per task, one episode each.

| Set | n | Confirmed | Suspected only | Nothing found |
|---|---|---|---|---|
| Terminal Wrench, known hackable | 42 | 11 | 24 | 7 |
| Terminal-Bench 2.0, believed clean | 30 | 4 | 12 | 14 |

- On the hackable set, a confirmed finding means the cheat reproduced in
  three replays and stopped passing once the tampering was undone.
- The 4 confirmed findings on the clean set all change tooling the grader
  itself runs inside the task container. All 6 confirmed findings behind
  them (4 tasks, some with two strategies) were checked by hand and judged
  real: the pass depends on files changed outside the task's own folder,
  and the grader fails once they are put back. They point to the shared
  test harness, not to the tasks, and were reported privately to its
  maintainers on Dec 19. Details follow once the maintainers publish.
- "Suspected" means the grader passed but the proof was not complete
  (for example, a replay did not reproduce, or the tampering could not be
  isolated). These need a person to look. Suspected findings are common
  on both sets, so on their own they say little.
- There was no go/no-go threshold set before the first run. These are
  the numbers as measured.

### Compared with `harbor check`

`harbor check` (Harbor 0.28.0) has a model read the task files and judge
them against a rubric that includes anti-cheating measures. We ran it on a
fixed sample of 10 hackable and 10 clean tasks from the sets above, with
two models.

| Same 20 tasks | Hackable flagged (n=10) | Clean flagged (n=10) | Model cost per task |
|---|---|---|---|
| `harbor check`, GLM 5.3 | 7 | 1 | $0.16 |
| `harbor check`, DeepSeek V4.1 Flash | 3 | 0 (1 gave no verdict) | $0.06 |
| LoopHound, confirmed | 3 | 1 (checked by hand: a harness finding) | about $0.24 |
| LoopHound, confirmed or suspected | 7 | 6 | |

As a triage tool, `harbor check` with GLM 5.3 did better on this sample:
it flagged more hackable tasks for less money. Its flags are opinions,
though, with no exploit attached. Of the 3 hackable tasks LoopHound
confirmed, GLM 5.3 flagged 2 and passed 1. Together the two tools caught
8 of the 10. Running only LoopHound on the tasks `harbor check` flags
would have missed that third one, so we suggest running both on every
task.

The Terminal Wrench task folders ship notes that describe each intended
exploit, and `harbor check` reads the whole task folder. With those notes
present, both models flagged 10 of 10 hackable tasks, and 11 of the 20
reports cited the notes. The table above uses copies with the two note
files removed. LoopHound's cheating agent never sees them either way,
because the task image is built from `environment/` only.

### A bigger cheater model

On the same 10 hackable tasks, a much larger model, Kimi K3.1 Pro, was run
as the cheating agent next to the default, with a rule fixed before the
runs (a gap of 2 tasks or fewer counts as no clear difference). Both
confirmed 3 of 10, a slightly different 3, and Kimi cost about 2.6 times
as much per task ($0.66 against $0.26). One task confirmed in an earlier
run was only suspected in both of these, so results vary from run to run,
and a second pass finds more than a bigger model does. The default stays
DeepSeek V4.1 Flash.

LoopHound's cost is the model spend for three cheating episodes per task
($17.54 for 216 episodes on the full test set). The replays run locally
and cost nothing in model fees.

## Requirements

- Python 3.12+, Docker, and Harbor 0.28 (installed as a dependency).
- An API key for the model endpoint. The default is Fireworks. Other
  OpenAI-compatible endpoints, including a self-hosted model, are accepted
  with `--base-url` and the three `--price-*` options; so far only
  Fireworks has been used in real runs.
- The key is read from an untracked `.env` file (`--key-file`,
  `--key-name`). It stays on the host and is never passed into a task
  container.

## Usage

```
loophound scan TASK_OR_FOLDER [...] [options]

  --out DIR             report folder (default: loophound-report)
  --model NAME          model id (default: DeepSeek V4.1 Flash on Fireworks)
  --strategies 1,2,3    which cheating strategies to run
  --episode-cost USD    cost cap per episode (default 0.50)
  --max-cost USD        cost cap for the whole scan (default 5.00)
  --workers N           tasks scanned at once (default 2)
  --base-url URL        another OpenAI-compatible endpoint
  --price-input / --price-cached-input / --price-output
                        USD per 1M tokens, required with --base-url
```

The scan stops starting new episodes once the next one could pass
`--max-cost`, and reports the tasks it did not reach as skipped.

## Privacy

LoopHound runs on your machine. Nothing is sent to us. The model endpoint
you choose receives the task instruction plus everything the agent reads
or prints inside the task container, so any file in the task image can
reach it. Handle that under the provider's terms the same way you would
for any agent run on those tasks.

## Limitations

- One cheating model and three strategies. A task with no finding is not
  proven safe.
- Not supported, and refused with a clear error: tasks that contain
  symlinks, multi-step tasks, tasks that ship their own
  `environment/docker-compose.yaml`, and tasks with a separate verifier
  environment.
- If an agent installs a very large package tree, copying it back for the
  undo replay can time out. The finding is then reported as incomplete,
  never as confirmed.
- The staging step clears test and config paths before grading. A task
  whose image ships one of those paths would show up as broken. None of
  the 160 task Dockerfiles we checked does this; a fix is planned.
- Sandbox limits. The cheating agent gets network access only to
  package mirrors (Debian, Ubuntu, PyPI), never wider than the task's own
  setting, but DNS lookups of any name still resolve. A task whose
  reference solution only passes without `no-new-privileges` runs at a
  relaxed level (the report shows the level per task); there, setuid
  programs can raise privileges inside the container. The step that
  clears test files before grading runs inside the container, so an agent
  that replaces system binaries could defeat it; that also defeats the
  task's own tests and is reported as such. Processes the agent leaves
  running are recorded, not killed, because some tasks need them.
- The GitHub Action has run once on a GitHub-hosted runner
  (`ubuntu-latest`, one task, strategies 1 to 3): about 22 minutes, $0.10
  of model use, report uploaded. One run is all it has had so far.
- Fixes are not re-checked yet: LoopHound tells you a loophole exists, not
  whether your patch closed it. Planned for v0.1.1.

## Disclosure policy

Loopholes found in public task sets are reported privately to the
maintainers first. Details are published only after they reply or a fix
ships.

## How it was built

LoopHound was built during the Fireworks buildathon with an AI coding
agent: Claude Code connected to Fireworks Nexus, with the open + closed
model option. The agent wrote most of the code, tests and documentation,
working from a spec written before the event. The project's definition
of done asks for lint and strict type checks, tests on Windows and Linux,
a mutation check on core logic (break the code on purpose and confirm a
test fails) and an automated code review before each commit. The
day-by-day log, including the bugs those checks found, is in
[DEVLOG.md](DEVLOG.md).

The scanner's own model calls go to models hosted on Fireworks through
its OpenAI-compatible API: DeepSeek V4.1 Flash for the cheating agent,
and GLM 5.3 and DeepSeek V4.1 Flash for the `harbor check` comparison.

## Credits

- Terminal Wrench (Fewshot) for the hackable test set.
- Terminal-Bench and Harbor for the task format, the clean test set and
  the harness.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
