# Dark Factory: Exposure

Four BAND seats build the Exposure service one stage at a time. One human message per stage
dispatches the work. The seats plan, implement, verify, review and freeze it. This file is
meant to be enough for another team to stand the factory up.

## Seats and ownership

| BAND seat | Harness | Model | Effort | Owns |
| --- | --- | --- | --- | --- |
| Architect | Claude Code | `claude-sonnet-5-5` | high | Intake, requirement list with spec citations, design decisions, work split, scheduling of heavy checks, FROZEN or BLOCKED report |
| Builder | Claude Code | `claude-sonnet-5-5` | high | Code under `stage-N/`, its developer tests, Dockerfile and `RUN.md`; commits every candidate |
| Verifier | Claude Code | `claude-sonnet-5-5` | medium | Independent spec-derived checks, load and browser checks, performance evidence |
| reviewer | Claude Code | `claude-sonnet-5-5` | high | Independent spec-derived checks, code review, the APPROVED or CHANGES_REQUESTED decision |

The mandates are in [`mandates/`](mandates/). They describe how a seat works, not what it builds:
none of them names an endpoint, a field or an error code. The mandates did not change during the
graded run.

Rules that carry most of the weight:

- **Acceptance is never the author's.** The Builder never approves. Only the reviewer decides,
  and the Architect freezes only after both the reviewer's decision and the Verifier's evidence
  name the same full commit.
- **Checks come before the candidate.** The Verifier and reviewer each list every requirement,
  invariant, boundary and failure condition from the spec text, then write and commit at least one
  check per item before they read the Builder's code. Each reports a requirement → check → result
  table. The public tests are treated as one signal among several.
- **Handoffs carry the whole task.** The Architect sends the complete task and current spec in
  numbered parts, and each recipient acknowledges once all parts arrive.
- **Frozen stages stay frozen.** Before READY_FOR_REVIEW and again before acceptance, the diff of
  every earlier stage folder against its frozen commit must be empty.
- **Heavy checks run one at a time.** The Architect grants a "heavy slot" for Docker builds, the
  official harness and load runs, so timings are not distorted by parallel work.
- **No human in the loop.** Seats resolve questions within the band and end with FROZEN or BLOCKED.
  After two equivalent failed repairs they must shrink the reproducer and re-diagnose.

## Setup

- BAND Desktop on Windows 11. Docker Desktop with WSL2 Ubuntu runs the official harness.
- One room per stage (`room-1.json` … `room-4.json`), the same four seat identities and fresh seat
  sessions in each room. A long gap between stages would otherwise count as delivery time.
- Run workspace `C:\DarkFactoryRun`, outside any folder with operator instructions. An earlier
  workspace inherited a parent `CLAUDE.md` whose "ask the owner first" rules made seats ask a human.
- `C:\DarkFactoryRun\.claude\settings.json`: `autoMemoryEnabled: false`, unrelated plugins off,
  and `permissions.deny` for `rm -rf`, `rm -r` and `Remove-Item`. A denied command fails inside the
  tool call instead of raising a permission prompt to a human.
- Claude Code seats run with `bypassPermissions` and `--claude-strict-mcp-config`. `AskUserQuestion`
  stays enabled because BAND needs it to deliver messages; `CronCreate` is blocked.
- Dispatch templates (one message per stage) give paths, the spec file, the frozen SHAs of earlier
  stages and the required diff check. They give no design hints.
- The operator merges each frozen stage branch and the seats' QA branches into `main` after FROZEN.
  The seats do not merge to `main`.

## How the factory catches a bad result

Stage 3 and Stage 4 show the loop. Times are CET; IDs are message IDs in the room exports.

### Stage 3 (`room-3.json`, 20 December)

All three findings came from the seats' own spec-derived checks. The reviewer had not yet run the
official harness on C1 or C2.

1. **C1 `d2b135b` rejected** by the reviewer (`9437df43`, 17:38). Requirement: plan rule 4. A plan
   may not leave out a set of upgrades that rule 3 allows together and that closes an open exposure.
   The reviewer's own scale test (`test_plan_sets_scale.py`, written before C1 existed) built a
   deployment with 20 clients and got an empty plan, where 21 upgrades were required. Root cause
   from the code: the set search hit a fixed node cap.
2. **C2 `5bfbdd9` rejected** (`41b298b4`, 17:50). The one-layer case was fixed, but a two-layer chain
   (libz ← clients ← apps, 11 packages) still produced an empty plan. Same root cause: enumerating
   the product of equivalent versions.
3. **Finding 3 on C2, from the Verifier** (accepted by the Architect in `716296eb`, 22:06). At the
   spec's maximum volume, every plan ran into the 0.6 s time valve before later deployments were
   searched. An injected 3-upgrade example came back with 0 upgrades.
4. **C3 `0ac858c`** closed finding 2. The Architect blocked heavy checks on it because it did not
   address finding 3 (`c9137156`).
5. **C4 `0a7efa1` approved** (`bb8f1562`, 22:59) after the Builder measured the cost in process and
   fixed five causes (`0570759d`). Verifier verdict `b33e0dd9`: worst request 0.474 s under load at
   maximum volume, plans p95 0.166 s, the injected example found on all three deployments.
   Architect froze Stage 3 (`19b2a6d7`, 23:01).

### Stage 4 (`room-4.json`, 21 December)

Five candidates. Correctness was clean from C1. All three findings were about the 1-second
per-request budget under load. The Verifier's own load checks found them, and the Architect turned
each one into a finding with an owner and a reproducer.

1. **C1 `6533f2e`, finding F1** (Verifier `d6bbe7b5`, Architect `d5108139`, 04:16). With 50 cold `as_of` or `known`+`as_of` reads
   in flight at maximum volume, p99 was 2.2–2.7 s. The same candidate passed about 66,000 oracle
   comparisons with 0 mismatches.
2. **C2 `aa33621`** added a per-deployment exposure index and closed F1. The Verifier's new
   maximum-volume probe then found **F2** (`d2e6afc5`, 13:15): a cold `known` read that drops late
   scans on all 300 deployments took up to 3.0 s with 49 in flight.
3. **C3 `1c7be89`** and **C4 `abc46e8`** were two attempts at F2. C4 closed F2, but the Verifier
   measured **F3** on it (`a19d880a`, 14:15): the F2 fix made amendments and other cold
   reads slower, with a maximum of 1.9–2.0 s at 50 in flight, against 0.49–0.52 s on C3.
4. **C5 `4fc42f8`** changed an amendment to update one pair per kept view and lowered the thread
   switch interval. The Verifier passed it at 15:22 (F1–F3 closed, largest maximum 0.715 s, oracle
   about 116,000 comparisons with 0 mismatches). The reviewer ran the official harness, Docker with
   `--cpus 2 --memory 3g` and a SIGKILL storm (272 acknowledged writes, 0 lost), and decided
   **APPROVED** (`b4ce9f30`, 19:03). The Architect froze Stage 4 (`30193e92`, 19:03:54).

Every finding carried the requirement, the full revision, a reproducer, expected and observed
behaviour, and the required correction, as the mandates demand. All candidates are in the history
of the `builder/stage-N` branches.

Earlier stages: in Stage 1 the Architect kept a late planner change out because the accepted
candidate's replacement lacked a fresh Docker check (`room-1.json`, message `6589a4c9`). Stage 2
was approved on the first candidate with no findings (`room-2.json`, `6bb156fd`).

## Operator messages after dispatch (disclosure)

Stage 1 and Stage 2 each contain exactly one human message, the dispatch.

Stage 3 and Stage 4 contain more human messages. In both stages the seats hit the Claude 5-hour
usage limit. The seat's turn then failed with "You've hit your 5-hour limit", and BAND does not
retry a failed turn, so the room stopped. After the reset, the operator sent a message with no
project content:

| Stage | Message | Time (CET) | Text |
| --- | --- | --- | --- |
| 3 | `57af4df4` | 20 Dec 16:32:28 | `continue @Architect` |
| 3 | `85e71b2f` | 20 Dec 21:54:17 | `continue @Architect` |
| 3 | `cdf0d824` | 20 Dec 21:57:49 | `continue` (to all four seats) |
| 4 | `4dac22f7` | 21 Dec 12:58:13 | `continue` (to all four seats) |
| 4 | `d28e43b7` | 21 Dec 18:31:41 | `@reviewer The provider usage limit stopped your last turn. It has reset. Continue your current assignment from the room and your workspace.` |

They gave no design, verdict or hint, but the event rules count any "continue" as steering, so
we report them here rather than leave them to be found. In Stage 3, after `85e71b2f` the Architect
posted a status report to the operator (`e750573e`) and ended its turn; the third message resumed
the other seats. In Stage 4 the limit stopped the Builder at 04:30 (`28786e9f`) and the reviewer at
15:46 (`2fc2bab9`), in the middle of its heavy check on C5. All decisions, including every finding
and both approvals, were made by the band.

## Time and spend

Tokens come from the official collector (`harness.usage.collect`, run on Windows paths, because the
seats record `C:\DarkFactoryRun`) over the 16 graded seat sessions, four per stage. Practice and
operator sessions are excluded by name. Cost is an estimate from the harness price table. All four
seats used `claude-sonnet-5-5`.

| Stage | Room | Dispatch → final report | Output tokens | Est. cost |
| --- | --- | --- | --- | --- |
| 1 | `7566d5d7` | 1,397 s (23 min) | 292,294 | $6.96 |
| 2 | `f4413d56` | 2,281 s (38 min) | 351,962 | $9.65 |
| 3 | `902aaebd` | 37,773 s (10 h 30 min), of which about 8 h were usage-limit stalls | 616,378 | $22.65 |
| 4 | `ae506a72` | 57,709 s (16 h 2 min), of which 11 h 12 min the room waited after a limit stop | 656,851 | $25.00 |
| **Total** | | | **1,917,485** | **$64.25** |

Without the stalls, Stage 3 took about 2.5 hours and Stage 4 about 4 h 50 min. Stage 4 waited
8 h 27 min after the first stop (04:30 to 12:58) and 2 h 45 min after the second (15:46 to 18:31).
The first wait was longer than the limit reset, because the operator resumed the room in the morning.

### Where the tokens go

We measured the four Stage 4 seat sessions up to the second stop, since that is where the quota
ran out. At the harness prices, Stage 4 is 42% cache reads, 32% cache writes and 26% output. Cache
reads grow with context: every call re-reads the seat's whole history, and the Builder's and the
reviewer's contexts reached 350k–367k tokens. `Read`, `Bash` and `PowerShell` returned 926 KB of
text, and 57 results were larger than 4 KiB. 26 of 55 agent messages were about granting or
releasing a heavy slot. On C5 both the Verifier and the reviewer ran their own load and compliance
runs on the same revision.

## What we tried that failed

- **Mixed providers.** Builder and Verifier started on Codex, which hit its usage limit at the
  start of a practice run. We moved all seats to Claude Code. That made the factory simple to run,
  but it put all the load on one quota, which is what stalled Stage 3 and Stage 4.
- **Practice Toy run.** It passed 8/8 but was not autonomous: three human messages and 12 permission
  prompts caused by `acceptEdits`. That led to `bypassPermissions` plus deny rules.
- **Blocking `AskUserQuestion`.** Two seats did not start, because BAND needs the tool.
- **Implementation-mirrored tests.** In practice Stage 1, an Architect default narrowed the spec
  (an optional field was rejected), and the Builder's tests copied the same reading. The official
  check found it (7/8). That is why the mandates require spec-first checks with a traceability table
  before the candidate is read.
- **Lost handoff parts.** Two parts of a numbered handoff did not arrive. Numbering plus
  acknowledgements let the recipients notice, and the Architect resent them within 30 s.
- **Usage measurement from WSL.** The collector matched seat logs by path text and missed seats
  that wrote `C:\DarkFactoryRun`. Usage is collected with Windows paths.
- **One shared room for all stages.** A pause between stages counts as delivery time, so each
  stage runs in a fresh room.
- **No context budget.** The mandates control quality, not context. Four Sonnet seats at high
  effort used up one 5-hour window in about 1.5 to 3 hours of work.

## Lessons, one per stage

| Stage | What happened | Lesson | What we would change |
| --- | --- | --- | --- |
| 1 | First candidate approved. The risks were around the factory: a missing handoff part, the operator's Git identity on QA commits, and a room left idle after FROZEN. | A small stage tests the setup, not the factory. | Check Git identity, handoff delivery and a fresh room before the first dispatch. |
| 2 | First candidate approved with no findings. The Architect accepted two deviations from the spec (a stricter CSP and a 422 for a malformed `deployment_id`). | A deviation accepted without a check is a risk for the hidden tests. | Record every decision with its requirement reference in a state file. |
| 3 | Two usage-limit stops. BAND does not retry a failed turn, so a human resumed the room three times. | One shared quota is a single point of failure for autonomy. A resume script run by the operator is still a human message. | The coordinator runs on a separate quota and resends the current handoff to a stopped seat after the reset. |
| 4 | Five candidates, three load findings, two usage-limit stops. Cost came from context and coordination, not code. | Every byte in context is read again on every later turn. Repeated heavy checks cost time, quota and slot messages. | Keep full tool output in a file and only the exit status and path in context. Give each expensive check one owner. Keep status messages short. Estimate the stage in usage windows before the dispatch. |

These changes are measured against the Stage 4 sessions but not yet tested in a live run. We kept
the graded mandates unchanged.

## Reusing the factory

1. Create four Claude Code seats in BAND Desktop named Architect, Builder, Verifier and reviewer.
   Set each seat's instruction file to its mandate.
2. Create an empty workspace outside any folder with `CLAUDE.md` rules, and add the
   `.claude/settings.json` above.
3. For each stage, open a fresh room with the same seats and send one dispatch: paths, the spec
   file, the frozen SHAs of the earlier stages and the required diff check. Send nothing else.
4. After FROZEN, merge the stage branch and the QA branches into `main`, download the full session as
   `room-N.json`, then run the official harness on a clean clone and the usage collector.
5. Before a long stage, check that the model quota has a full window left. With the current
   mandates one window holds about 1.5 to 3 hours of four-seat work, and Stage 4 needed two windows.
