# Exposure — Stage 3: build and run

Python 3.12, **standard library only** (no runtime dependency to download or justify).
Run all commands from this directory (`stage-3/`).

## Build and start (one command each)

```sh
docker build -t exposure-stage3 .
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-stage3
```

`GET http://localhost:8080/health` answers `200` once the journal has been replayed (`503`
before that; start-up takes well under a second at the stage's maximum data volume). The
service never needs outbound network access at run time.

Without Docker: `PORT=8080 DATA_DIR=./data python -m app`.

## Durability

Every state change (together with its idempotency record and the highest accepted day) is
appended to a checksummed journal in `DATA_DIR` (`/data` in the image, declared a `VOLUME`)
and `fdatasync`ed **before** the HTTP response is written. A torn tail left by `kill -9` or a
power cut is detected by its CRC and discarded on start. `POST /_test/reset` and
`POST /_test/import` write an atomic snapshot (`snapshot.json`) and start a fresh journal; a
long journal is compacted into a snapshot at start-up. To keep state across `docker rm`,
mount a volume (`-v exposure-data:/data`); a plain `docker restart` / `docker kill` +
`docker start` keeps the container's own `/data` anyway.

## Dev tests

```sh
python -B -m unittest discover -s tests -v      # stage-1/2 suites (API, versions, durability, import/export, dashboard) and
                                                 # test_stage3.py: requires, via, rule 3/4 against a brute-force oracle, as_of, stage-2 import
python -B tests/loadtest.py                      # section 2 maximum volume over HTTP (requires on every release, as_of reads, 50 readers)
python -B tests/plan_stress.py [REQ] [SLOTS]     # planner timing at maximum volume, in process; prints how often the time valve fired
                                                 # (INJECT=1 adds the spec's libz/api/worker example to three deployments)
ORACLE_N=600 ORACLE_SEED=7 python -B -m unittest discover -s tests -p test_stage3.py -k random_small   # more oracle instances
```

The tests start the real service as a subprocess in a temporary data dir and kill it hard to
prove restart durability. They also start the real `../stage-1` and `../stage-2` services to
produce the documents the upgrade imports must accept. They need nothing beyond Python 3.12.

## Stage 3 at a glance

* **`requires`** (`app/validate.py: parse_requires`): a release may carry up to 10
  `{"package", "range"}` entries naming another package of the same ecosystem (not itself,
  once each); ranges follow the release's ecosystem; the record always shows `requires`.
  A malformed `requires` is `422` before any state check (so before `409 already_released`).
* **`via`** (`State.via_map`): the top-level packages (those no other running package requires,
  whether or not the requirement holds) from which an exposure's package is reached through
  requirements between the packages the deployment runs; names in string order. A set of
  packages that only require one another and that nothing else requires has no top-level
  package, so `via` is `[]` for it.
* **Plans** (`app/planner.py`): a deployment's upgrades in a plan are judged together (rule 3):
  after them every requirement of an upgraded package holds (the required package must run, at
  an acceptable version) and so does every requirement *on* an upgraded package; requirements
  between two packages that stay as they are are not looked at. The starting policy is the
  stage-3 one: walk the list, add a single upgrade (to the oldest version that closes the
  exposure and that rule 3 and the slots allow), walk again; when a walk adds nothing take the
  first exposure of the list that a *set* of upgrades of its deployment would close and add a
  set with the fewest upgrades, then the fewest new slots (an upgrade joining a slot already
  taken is free), then the oldest versions in (ecosystem, package) order; walk again; stop when
  there is none. Stopping is rule 4.
* **`as_of`** on `GET /exposures`, `GET /summary` and `GET /deployments/{id}`: see the
  assumptions below. History is derived from the same state the journal rebuilds (every scan, every
  change and every exposure's opening and closing day are kept), so it survives `kill -9`
  and export/import. Answers for days before the highest accepted day cannot change any more and are
  cached; `as_of` equal to the highest day takes the same path as no `as_of`.
* **Upgrades**: `POST /_test/import` takes this service's documents (format
  `exposure-stage3-state`, version 3), the stage-2 service's (`exposure-stage2-state`) and the
  stage-1 service's (`exposure-stage1-state`). Documents from the older services get
  `requires: []` on every release, keep every package's ecosystem, and set the **`as_of` floor** to
  the highest day the document records: an earlier `as_of` is `422`. The floor is part of
  this service's own export, so it survives export/import and restarts.
* Stage 2 contracts are unchanged: ecosystems, slots, yanks, freezes, `GET /exposures?ecosystem=`,
  the dashboard (`/dashboard`, no token; `via` is an extra field it ignores).

## Assumptions (where the specification is ambiguous)

Stage-1/2 assumptions A1-A11 below still hold. Stage 3 adds:

* **A12 — `requires` entries.** Exactly `package` and `range` (both required); the range has
  both keys `introduced` and `fixed` (each may be `null`), as for an advisory; bounds are
  validated in the release's ecosystem and `introduced` must be older than `fixed`. Order is kept as
  published. A release is "the same release" by same-version class whatever `requires` says.
* **A13 — requirements and releases.** A package requires another on a deployment when the
  release of the version the deployment runs lists it (the release is found by same-version class).
  A required package the deployment does not run means the requirement does not hold.
* **A14 — rule 3 (plans), formally.** With `R` what the deployment runs, `E` its upgrades in
  the plan and `R'` = `R` with `E` applied, every upgrade is a released, non-yanked, strictly
  newer version, at most one per package, and: (a) for every upgraded package and every
  requirement of the release of `R'[p]`, the required package is in `R'` and `R'[q]` is inside
  the range; (b) for every package `p` of `R'` and every requirement of its release naming an
  upgraded package `q`, `R'[q]` is inside the range. Requirements between two packages that are
  not upgraded are not checked (they may already be broken). Slots: as stage 2, per plan.
* **A15 — rule 4.** A plan with fewer than `slots` slots is valid only when no non-empty set of
  further upgrades of one deployment (packages without an upgrade in the plan, rule 3 allowing the
  set together with the deployment's upgrades, within `slots`, the deployment in window and not
  frozen) closes an open exposure of that deployment; the policy's stop condition is exactly this.
* **A16 — set tie-break.** Among the sets of the fewest upgrades that close the exposure,
  the one with the fewest new slots, then the one whose sorted `(package, version)` list is
  smallest (oldest versions first, packages in (ecosystem, package) order). Deterministic. The
  search tries the cheapest, oldest repairs first and, once it has a set, looks at the next
  3,000 search nodes for a better one (`IMPROVE_NODES`); when a search is larger than that, the
  tie-break is "the best of the first sets in search order" (the number of upgrades is always the
  minimum). Sets that are the only one of their size are unaffected.
* **A17 — planner limits (safety valve).** The set search is complete and its only way to give
  up is time. It deepens over the number of upgrades `k`; at every node each violated requirement
  must be repaired by changing one of its two packages (the one not yet changed, to a version that
  no requirement refuses; versions whose releases ask the same of the versions the other
  packages can still have, and that nothing else tells apart, are tried once, the oldest);
  a requirement with one way out is followed without branching, and the number of packages
  that must change (violations whose repairs share no package, plus what those changes force:
  dependants that no remaining version of a forced package satisfies, and packages that every
  remaining version of a forced package refuses) bounds what is still to come, so levels below
  the true size fail at once instead of enumerating the product of the clients' versions
  (libz plus 30 clients with 4 versions each, or libz <- clients <- apps <- tools chains of
  12 packages per layer, plan in a few tens of milliseconds).
  Time is shared out: a set search may use about its fair share of the time left (the time left
  divided by the exposures still to be searched, at least 10 ms; `PLAN_SLICE_K`,
  `PLAN_MIN_SLICE`), so one hard exposure cannot use up the time that the deployments after it
  need; a search that is cut off is given up for that exposure only (its deployment may stay
  short of rule 4) and the walk goes on. If one `POST /plans` takes about 0.6 s (`TIME_BUDGET` in
  `app/planner.py`; environment `PLAN_BUDGET` for experiments) the search stops and the plan built
  so far is returned: it satisfies rules 1-3 and 5 but may have fewer slots than rule 4 allows.
  The walk itself is cheap: adding one upgrade to a valid set only checks what that upgrade
  changes (`Plan.can_add`; `PLAN_CHECK=1` compares it and the refusals it remembers with the
  plain statement of rule 3, as the tests do), an exposure refused for want of another package's
  upgrade is looked at again only when that package is upgraded, what a deployment runs and the
  candidate versions are kept from plan to plan until a scan or a release changes them, and an
  exposure that no set of upgrades can close at all (found with nothing upgraded yet and slots to
  spare, which then holds whatever the plan has taken) is not searched again until a scan or a
  release changes something. At the stage's maximum volume the valve did not fire, also with ten
  requirements per release and a thousand slots (see below).
* **A18 — `as_of`.** An integer day written in decimal digits (the parser of `limit`:
  no sign, no fraction, no spaces; leading zeros allowed), at least the floor (0 unless an import
  set it) and at most the highest accepted day; anything else, or a repeated `as_of`, is
  `422 validation_failed`, decided after the deployment-id `404`/`403` checks and after `limit`
  and `after`. State at the end of day `d` is the state after the last accepted request with
  `day` at most `d`. On `GET /deployments/{id}` the order is token, caller, deployment `404`,
  then `as_of`. `/_test/reset` clears history.
* **A19 — `exposures` records in export.** Closed and open exposures keep their opening and
  closing days (a same-day open and close is a record with equal days and is never visible).
  A stage-3 export also carries each deployment's initial criticality and windows and the floor.

* **A1 — `POST /tokens` body.** `token` and `day` plus exactly one target: `team_id`
  (optionally with `"role":"team"`), `"feed": true`, `"scanner": true`, or `"role":"feed"` /
  `"role":"scanner"`. Anything else is `422`. The answer echoes the target and `day`
  (`{"token":{"team_id":..,"day":..}}`, `{"token":{"feed":true,"day":..}}`, ...), never the
  token. `token_taken` covers any token held now or ever (any caller, including reset
  tokens and tokens rotated away) since the last reset/import.
* **A2 — check order.** token (401) → caller (403) → path ids (404; an id that is not a
  valid id is also 404) → body and `Idempotency-Key` header (422) → repeated key → `stale_time`
  → state (unknown team 404, `token_taken`, `already_*`, `unknown_release`). Only outcomes
  reached from the repeated-key step on are stored for replay (including refusals and
  `stale_time`); `401/403/404 (path)/422` and `idempotency_key_reuse` are not stored.
* **A3 — GET /exposures.** `deployment_id` (404 if unknown or another team's) is checked
  before `limit`/`after` (422). Unknown query parameters are ignored; a repeated known
  parameter is `422`.
* **A4 — idempotency.** Scope is the caller (`feed`, `scanner`, `ops`, or the team), not its
  token. The fingerprint is a SHA-256 over method, path and the canonical (sorted-key) body.
  A key is valid when it is 1–200 printable ASCII characters.
* **A5 — scans.** A scan replaces what the deployment runs; a version may move down as well
  as up. A still-holding exposure keeps its `opened_day` and `fix_by` even when the
  version moves between two in-range versions.
* **A6 — JSON.** Floats (even `3.0`), booleans where integers are expected, duplicate object
  keys, `NaN`/`Infinity` and non-UTF-8 bodies are `422`. Days are unbounded exact integers.
* **A7 — routes.** Unknown route `404 not_found`; wrong method `405 method_not_allowed`.
* **A9 — stage-2 check order.** `POST /freezes` and `POST /yanks` follow the same order; the
  freeze's `deployment_id` is in the body, so an unknown / another team's deployment is a
  state check (`404`, after `422` and `stale_time`); an id that is not a valid id is `422`.
* **A10 — duplicate scan entries.** A package listed twice is judged by ecosystem and name, so
  `heron libz 1.0` and `heron libz 1.0.0` together are `422`; the same name in two ecosystems is fine.
* **A11 — dashboard.** The select and both buttons are visible from the start; the fleet
  (`summary-*`, `exposures`, rows) is hidden until `dashboard-open` succeeds and is removed again by
  any failed read (401, 403, other status, network). `dashboard-refresh` before a successful open
  does nothing. Choosing an ecosystem re-reads the fleet once opened.
* **A8 — ranges.** Both `introduced` and `fixed` keys are required in every range (each may
  be `null`).

## Limits observed (stage 3 maximum volume, local subprocess, one run)

`tests/loadtest.py`: 300 deployments × 30 packages over four ecosystems, 3,000 releases each
requiring up to six other packages of its ecosystem, 600 advisories, 20 yanks, ~43 freezes,
180 plans of 40 slots with the upgrades carried out (about 25,000 open exposures on day 1):
slowest plan ≈ 0.69 s (the planner stops searching at 0.6 s, see A17; none did), slowest
`GET /exposures?limit=500&as_of=` ≈ 0.17 s the first time a past day is read (≈ 0.02 s after),
`GET /summary?as_of=` and `GET /deployments/{id}?as_of=` < 0.04 s, export ≈ 0.5 s, import ≈ 2.6 s,
every other request < 0.13 s. With 50 client threads reading in a tight loop the slowest read took
≈ 0.95 s (the clients share one Python process with the timer; a read costs ≈ 0.02 s of service time).
`tests/memtest.py`: 300 deployments scanned on each of 180 days (54,000 scans of 30 packages) hold
≈ 560 MiB of state in process (stage 2 held ≈ 840 MiB for the same history).
`tests/plan_stress.py` (in process, Python 3.12, the 300 × 30 × 3,000 × 600 fleet above; 30 plans
carried out one after the other): `6 40` mean plan 0.17 s; `10 40` mean 0.20 s, slowest 0.32 s;
`10 1000` (ten requirements per release, a thousand slots) mean 0.15 s, slowest 0.45 s; the valve
did not fire in any of them (before: `10 1000` took 1.4 s without a valve and was cut off at
0.6 s). `INJECT=1 python tests/plan_stress.py 10 1000` adds the spec's libz/api/worker example
(low severity, so it comes last) to three deployments and prints the plans that contain it.
