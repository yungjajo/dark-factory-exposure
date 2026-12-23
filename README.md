# Dark Factory: Exposure track

> After the hackathon we improved only the `stage-4/` planner and measured it ourselves with the
> organisers' simulator; this is not a jury score. What changed, the results and the limits are in
> [POST_HACKATHON.md](POST_HACKATHON.md).

A four-seat BAND factory (Architect, Builder, Verifier, reviewer, all on Claude Code with
`claude-sonnet-5-5`) built the Exposure service through all four stages. Each stage was dispatched
with one message in its own BAND room. The code under `stage-N/` was written and committed by the
seats. How the factory works, what it cost, what it caught and what we learned is in
[FACTORY.md](FACTORY.md).

## What to inspect

| Stage | Folder | Frozen revision | Room | Freeze message |
| --- | --- | --- | --- | --- |
| 1 | `stage-1/` | `2eda75d83bd7455ddcf0fbf2c6d68305e6c799ee` | `room-1.json` (`7566d5d7`) | `cad72854` |
| 2 | `stage-2/` | `66817c737866829d8cb7173ab8821db8f16867bd` | `room-2.json` (`f4413d56`) | `a3960700` |
| 3 | `stage-3/` | `0a7efa1ebdc7f976ac33202c58e9d5d50ba49ca6` | `room-3.json` (`902aaebd`) | `19b2a6d7` |
| 4 | `stage-4/` | `4fc42f88b115b503a076fc0f7feb1bdc66a55b8a` | `room-4.json` (`ae506a72`) | `30193e92` |

Each stage folder is a complete service. Follow its `RUN.md`; `docker build` and `docker run` are
enough. Each later folder is the previous one carried forward, and every earlier folder is
byte-identical to its frozen revision.

- `mandates/` holds the four seats' mandates, with harness, model and effort in each header.
- `room-N.json` holds the full session download of each stage's room, unedited.
- `usage.json` was written by the official usage collector over the 16 graded seat sessions.
- `qa/stage-N/` holds the Verifier's and reviewer's spec-derived checks and traceability tables,
  committed by those seats on their own branches.

**Stage 3 and Stage 4 have operator messages after the dispatch: three in Stage 3, two in Stage 4.**
They are content-free resume messages, sent after Claude usage-limit stops.
[FACTORY.md](FACTORY.md#operator-messages-after-dispatch-disclosure) lists them.

## Checks we ran

The official harness in isolated mode ran with `--all` on a clean clone of `main` at
`d1babd25d89958be9fd7325ff62b15f15fa5b805`. Every folder claims its own stage, with 0 leaks and
0 fabrications:

| Folder | Stage 1 | Stage 2 | Stage 3 | Stage 4 | Claimed |
| --- | --- | --- | --- | --- | --- |
| `stage-1/` | pass | fail | | | 1 |
| `stage-2/` | pass | pass | fail | | 2 |
| `stage-3/` | pass | pass | pass | fail | 3 |
| `stage-4/` | 8/8 | 12/12 | 6/6 | 6/6 | 4 |

The shipped checks are a portion of the judges' tests, which is why the band also built its own
checks from the spec text. For Stage 4 that includes an oracle with about 116,000 comparisons,
load runs with 50 requests in flight at the spec's maximum volume, and a SIGKILL durability storm.

~~~sh
python -m harness check <this-repo> --track exposure
python -m harness run --track exposure --repo <clean-clone> --all --mode isolated --out <new-dir>
~~~
