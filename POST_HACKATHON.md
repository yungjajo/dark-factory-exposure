# After the hackathon

The tag `hackathon-submission` (`e803292`, 21 December 2026) marks what was submitted. Everything
on the branch `post-hackathon` after that tag was done later and is not part of the graded entry.

## What was built when

| When | What | Who | Source |
| --- | --- | --- | --- |
| Hackathon, up to `hackathon-submission` | `stage-1/` to `stage-4/`, the seats' checks under `qa/`, the room exports, `usage.json`, `README.md`, `FACTORY.md` | the four-seat BAND factory; the operator wrote the submission documents | `README.md`, `FACTORY.md`, `git log hackathon-submission` |
| After, `bc6dcd5` to `1155e54` | `tools/measure.py` (scores `stage-4/` against the stage-4 simulator), `tools/gate.py` (accept or reject an experiment), `experiments.jsonl` (journal E00-E05), `DECISIONS.md`, three planner changes in `stage-4/app/planner.py`, rule-based plan tests in `stage-4/tests/` | the operator with one Claude Code session (`claude-opus-5-5`) | `git log hackathon-submission..post-hackathon`, every commit carries `Co-Authored-By: Claude Opus 5.5` |

`stage-1/`, `stage-2/` and `stage-3/` are unchanged since the tag. In `stage-4/app/` only
`planner.py` changed (112 lines added, 5 removed; `git diff --stat hackathon-submission
post-hackathon -- stage-4/app`). So `stage-4/` on this branch is no longer the revision frozen by
the factory (`4fc42f8`, see `README.md`).

## Results

The score of a quarter is how far its loss falls below the loss of the `hackathon-submission`
version on the same quarter: 0 is the same loss, 100 is no loss. It is our own measurement with
the organisers' simulator (`tools/README.md`), not a jury score.

| Profile | Seeds 1-5 (tuning) | Seeds 101-105 (holdout) |
| --- | --- | --- |
| standard | 26.8 | 21.7 |
| shared | 18.4 | 16.7 |
| staggered | 16.4 | 15.6 |
| interrupted | 18.7 | 16.2 |
| **mean of 20 quarters** | **20.1** | **17.6** |
| quarters better than `hackathon-submission` | 20 of 20 | 20 of 20 |
| broken rules | 0 | 0 |
| slowest answer | 0.373 s | 0.719 s |

Sources: seeds 1-5 are journal entry E05 in `experiments.jsonl` (measured on `a44c737`, gate
verdict PRZYJĘTE recorded in the entry, committed in `1155e54`). The holdout is
[`evidence/holdout-20261223-034322.json`](evidence/holdout-20261223-034322.json), measured on
`1155e54` with `tools/measure.py --holdout`; by design `--holdout` writes to a cache outside the
journal, and the file was copied unchanged from there.

Seeds 101-105 are now used up: they have been seen, so they are no longer a holdout. The next
holdout will use seeds 201-205.

The holdout is 2.5 points lower than seeds 1-5. That is less than the spread between single seeds
(mean per seed 15.7-26.7 on seeds 1-5 and 13.4-28.1 on the holdout, same files), every profile
stays above 0 and the order of the profiles is the same, so we see no clear sign of tuning to
seeds 1-5. `standard` drops the most (5.1 points); five seeds cannot tell whether that is noise.

The official harness in isolated mode, run with `--all` on a clean clone of `1155e54` (the same
tree as this branch), still finds every folder claiming its own stage, each with a pass share of 1.0
([`evidence/harness-isolated-all-20261223-044729-summary.json`](evidence/harness-isolated-all-20261223-044729-summary.json),
the run's `summary.json`, copied unchanged). For `stage-4/` that is 8/8, 12/12, 6/6 and 6/6 checks
with 0 leaks, as its `stage-4/report.json` from the same run shows; that per-stage report was not
copied into the repository.

## The three planner changes

Journal entries E02-E04 are experiments E01-E03 (field `experiment`).

1. **E01** (`d4551c8`): when a package is upgraded, it goes to the version that closes the most
   risk on that deployment, minus the risk the new version itself brings, not simply the oldest
   version that fixes the problem.
2. **E02** (`8cd6724`): upgrades are ranked by what they gain per maintenance slot, so several
   deployments that move the same package to the same version in one shared slot count together.
3. **E03** (`45c347b`): an open exposure is weighed by the loss it will cause until that
   deployment's next usable window, including the five-fold weight past its fix-by day, not only
   by its weight on the day of the plan.

Each was accepted on the sum of losses over seeds 1-5 (entries E02-E04, `8f2838d`, `39108c8`,
`1674cb0`), before the gate existed. E05 then checked all three together against
`hackathon-submission` quarter by quarter with `tools/gate.py`.

Five stage-4 tests compared plans with the starting policy rather than with the specification's
rules, so they failed as soon as the planner chose differently. `43d4498` replaced that comparison
with a check of rules 3 and 4 as the specification states them (`stage-4/tests/plan_rules.py`).
After it, 130 tests run with 0 failures (gate record in E05).

## Fixes after the review of 28 December 2026

- **Empty plans at the maximum volume.** `slot_order` (E02) summed the gain of every version
  separately. With 300 deployments and 600 advisories that took 0.56 s of processor time of the
  0.6 s budget before the first upgrade was picked (`hackathon-submission`: 0.05 s), so on a busy
  or slower computer the plan came back empty: 4 of 40 plans of `tests/plan_stress.py 6 40` with
  three copies running at once, none on `hackathon-submission`. The gate measures the simulator's
  quarters, not the maximum volume. It now takes 0.24 s, and no plan was empty. `Gains` in
  `stage-4/app/planner.py` now works a sum out once per set of advisories; without a time limit the
  plans are identical to those of `1155e54` (three fleets compared). `tests/test_plan_scale.py`
  guards it. The scores above were not measured again.
- **Security** (`stage-4/RUN.md`, "Security"): an optional `ADMIN_TOKEN` for `/_test/*`, limits on
  the request body and on the size of a day, private data files, an unprivileged container user,
  Python 3.14. `tests/test_security.py` covers them. The official harness was not run on this version.

## Limits

- **Our own measurement, not a jury score.** The numbers above come from the simulator shipped to
  participants, run by `tools/measure.py`; the judges' held quarters and full test suites were not
  run.
- **Only `stage-4/` was improved.** Stages 1-3 are as submitted.
- **The 0.7 s limit is not met on the holdout.** One answer took 0.719 s (`POST /plans`,
  `staggered`, seed 105,
  [holdout file](evidence/holdout-20261223-034322.json)). The gate (`DECISIONS.md`, condition 6) asks for every
  answer below 0.7 s; the simulator's own limit is 1 s. The owner accepted this as an explicit
  exception, recorded in merge commit `40a1bc0`: in a separate measurement of that quarter the
  slowest `POST /plans` took 0.313 s on `hackathon-submission` and 0.340 s on the new version, and
  separate runs of the same code ranged from 0.34 to 0.48 s. Those figures come from a separate
  check by a second Claude session, in a Linux VM on the same computer, not saved in a file.
- The holdout was run once, and its seeds (101-105) are now used up; the next holdout uses
  201-205.

## Next step

Make the search for sets of upgrades faster without changing which plan it returns, so that the
slowest answer stays well below 0.7 s before the next planner experiment. `DECISIONS.md` already
says: an answer at or above 0.7 s means speed up first.
