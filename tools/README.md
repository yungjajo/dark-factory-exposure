# tools

## measure.py

Scores this checkout's `stage-4/` against the stage-4 simulator (`world_4.py`, `held.py`) and
appends the result to `experiments.jsonl`. The score of a quarter is how far its loss falls
below the loss of the version tagged `hackathon-submission` (0.0 = the same, 100 = no loss).

Run it in **WSL2**, not on Windows: on Windows `POST /plans` sometimes takes more than the
1 s limit, which has nothing to do with the code. The script refuses to run on Windows.

### Once

```sh
python3 -m venv ~/.venv-exposure
~/.venv-exposure/bin/python -m pip install -r tools/requirements.txt
```

### Commands

From PowerShell or Git Bash on the Windows side:

```sh
wsl -e bash -lc 'cd /mnt/c/Users/albar/Projekty/dark-factory-exposure && ~/.venv-exposure/bin/python tools/measure.py --quick --hypothesis "..."'
```

Inside a WSL shell, from `/mnt/c/Users/albar/Projekty/dark-factory-exposure`:

```sh
~/.venv-exposure/bin/python tools/measure.py --quick   --hypothesis "..."  # seed 1, ~3.5 min
~/.venv-exposure/bin/python tools/measure.py --full    --hypothesis "..."  # seeds 1-5, ~17 min
~/.venv-exposure/bin/python tools/measure.py --seed N  --hypothesis "..."  # one seed
~/.venv-exposure/bin/python tools/measure.py --holdout                      # seeds 101-105, not logged
```

Times are for the measured version only, with `start_loss` already cached; a seed that is not
cached yet also plays the tagged version once. `--no-log` plays without writing to the journal.
`--sim DIR` (or `EXPOSURE_SIM`) points at another simulator directory; by default it is read
from `/mnt/c/Users/albar/Projekty/dark-factory/starfield-buildathon-2026/challenges/exposure/test`
and never copied into the repo.

### What a run does

* starts the service (`python -m app` in `stage-4/`) on a free port with a fresh `DATA_DIR`
  and always stops it and removes the directory afterwards;
* plays every `world_4.PROFILES` quarter for the chosen seeds, runs `world_4.audit` and scores
  each with `held.quarter_score`;
* a quarter that fails only because an answer took more than 1 s is played again, at most twice
  (logged as `late_retries`); late three times it scores 0 and is marked LATE (for the tagged
  version the run stops). A broken rule is never played again: it scores 0 with its error;
* prints a table (profile, loss, start_loss, score, mean signed change of loss, slowest
  answer, late answers), the number of quarters better, worse and equal against the tagged
  version and the worst quarter, and appends an entry `Enn` to `experiments.jsonl`: commit,
  hypothesis, score before and after, worst profile (`null` when two or more share the lowest
  score), broken rules, late retries, the slowest answer with the number of late ones next to
  it, `counts`, `worst_quarter` and `quarters` (below). `--holdout` writes its results to the
  cache directory and never to the journal.

### The score

The score (`after`) is the mean of `held.quarter_score` over the quarters played, each scored
against its own `start_loss`, as `held.score` works it out; a broken quarter scores 0. A
profile's score is the mean over its quarters. It is never worked out from summed losses: a
sum is dominated by the quarters with the largest loss. `profiles.*.loss` and `start_loss` are
sums, for information only.

Every quarter is in `quarters`: `loss`, `start_loss`, `score` (clipped to 0..100 as `held`
does), `change_pct` = 100 × (loss − start_loss) / start_loss, signed and not clipped (negative:
a lower loss), and `outcome` (`better`, `worse` or `equal`; a broken quarter is `worse`).
`profiles.*.change_pct_mean` is the mean of `change_pct` over the profile's quarters.

Entries before E05 have no `quarters`: their `reason` texts compare summed losses, and the gate
treats them as having no per-quarter data.

## gate.py

Decides PRZYJĘTE or NIE PRZYJĘTE for one journal entry (DECISIONS.md lists the criteria; any
missing data is NIE PRZYJĘTE). Run the tests on the entry's commit first, with `stage-4/`
unchanged; they take about 10 minutes:

```sh
python tools/gate.py --run-tests                        # saves tests-<commit>.json under ~/.cache/dark-factory-exposure/gate
python tools/gate.py E05 --tests <that file>            # against hackathon-submission
python tools/gate.py E06 --tests <file> --against E05   # against an earlier entry on seeds 1-5
python tools/gate.py E05 --tests <file> --record        # also write the verdict into E05 as `gate`
python -m unittest tools/test_gate.py                   # the gate's own checks
```

Either side (Windows or WSL) works for the gate and the tests; the measurement stays in WSL.
Note that `id` in the journal is not the experiment's name: entries E02-E04 are experiments
E01-E03 (their `experiment` field).

### Cache

Everything lives on the Linux file system of WSL, never under `/mnt`
(override with `MEASURE_CACHE`, which must also be on the Linux side):

| path | what |
|---|---|
| `~/.cache/dark-factory-exposure/measure/start_loss-<commit>.json` | the tagged version's loss per `profile\|seed` |
| `~/.cache/dark-factory-exposure/measure/baseline-<commit>/stage-4/` | the tagged `stage-4/`, taken with `git archive` |
| `~/.cache/dark-factory-exposure/measure/run/` | each service's `DATA_DIR` and log, removed after the run |
| `~/.cache/dark-factory-exposure/measure/holdout/` | `--holdout` results |

`<commit>` is the first 12 characters of the tagged commit. Delete a file there to have it
worked out again.
