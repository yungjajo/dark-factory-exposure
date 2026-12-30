# Exposure — Stage 4: build and run

Python 3.14 (3.12 or later works), **standard library only** (no runtime dependency to download or justify).
Run all commands from this directory (`stage-4/`).

## Build and start (one command each)

```sh
docker build -t exposure-stage4 .
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-stage4
```

`GET http://localhost:8080/health` answers `200` once the journal has been replayed (`503`
before that; start-up takes well under a second at the stage's maximum data volume). The
service never needs outbound network access at run time.

Without Docker: `PORT=8080 DATA_DIR=./data python -m app`.

## Security

* **Set `ADMIN_TOKEN` wherever anyone else can reach the port** (`-e ADMIN_TOKEN`).
  `/_test/reset`, `/_test/import` and `/_test/export` then need `Authorization: Bearer
  <ADMIN_TOKEN>`. The specification leaves them open, so without the variable they stay open (the
  official harness needs that) and the service prints a warning at start: an export holds every
  token, and a reset replaces them.
* A request body may hold 1 MiB (`/_test/*`: 512 MiB). Anything longer, or a body whose framing is
  malformed, is `422` and the connection is closed without reading the rest.
* A day has at most 1,000 digits, like `as_of` and `known`; a longer one is `422`.
* The journal and the snapshot hold the tokens in plain text; new files are readable by the
  service's user only.
* The container runs as the user `exposure` (uid 10001). A volume written by an earlier image
  belongs to root; give it to that user once:
  `docker run --rm --user 0 -v exposure-data:/data exposure-stage4 chown -R 10001 /data`.
* The service speaks plain HTTP and does not limit how many connections a client opens: put a
  proxy with TLS and connection limits in front of it on a shared network.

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
python -B -m unittest discover -s tests -v      # stage-1/2/3 suites (API, versions, durability, import/export, dashboard, requires,
                                                 # via, rule 3/4 against a brute-force oracle, as_of) and, for stage 4:
                                                 #   test_stage4.py        amendments, withdrawals, since, late scans, acceptances, known,
                                                 #                         failed upgrades, import of a real stage-3 export
                                                 #   test_stage4_model.py  random histories against a naive model (tests/model4.py): late
                                                 #                         scans, known, restart, export/import (MODEL_N, MODEL_STEPS, MODEL_SEED)
                                                 #   test_stage4_plan.py   the planner oracle with acceptances, amendments, withdrawals, late scans
                                                 #   test_stage4_diff.py   K5: a workload without any stage-4 feature against the real ../stage-3
python -B tests/loadtest.py                      # section 2 maximum volume over HTTP (requires on every release, as_of reads, 50 readers)
python -B tests/plan_stress.py [REQ] [SLOTS]     # planner timing at maximum volume, in process; prints how often the time valve fired
                                                 # (INJECT=1 adds the spec's libz/api/worker example to three deployments)
ORACLE_N=600 ORACLE_SEED=7 python -B -m unittest discover -s tests -p test_stage3.py -k random_small   # more oracle instances
```

The tests start the real service as a subprocess in a temporary data dir and kill it hard to
prove restart durability. They also start the real `../stage-1`, `../stage-2` and `../stage-3` services to
produce the documents the upgrade imports must accept. They need nothing beyond Python 3.12 or later.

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

## Stage 4 at a glance

* **Moments.** Every accepted state-changing request has a `seq` (acceptance order); requests are
  ordered by `(day, seq)`. Every scan remembers `hw`, the highest accepted day before it (a scan
  is *late* when its day is below it). For every (deployment, advisory) pair the list of
  exposures `[opened_day, closed_day | null]` is recomputed from scratch from the deployment's
  scans and the advisory's publication / amendments / withdrawal in moment order
  (`app/state.py: pair_intervals`) whenever one of them changes; an exposure that closes and
  holds again (also on one day) is a new exposure. `fix_by`, `overdue`, weights, `exploited`
  and `accepted_until` are worked out when a day is read, from `opened_day`, the severity on that
  day, the criticality on that day, the flag and the acceptances.
* **Late scans.** A scan may be up to 14 days below the highest accepted day (`409 stale_time`
  below that; every other request: below the highest day). It is placed in moment order; the
  deployment runs what its last scan in that order reported, and `last_scan_day` is the highest
  scan day. The answer to a scan is the deployment as it is after it.
* **`known`.** `known=K` (with `as_of=D`, `D <= K <= highest`) leaves out, from the plain "as it is
  known now" view of day `D`, what was accepted after the first request with a day above `K`. Any
  request accepted after it has a day of at least `K+1` except a late scan, so the view differs
  from the plain one only by the late scans accepted after highest passed `K` (`hw > K`) and by
  an `exploited` flag whose request day is above `K`. Views without such scans are the cached
  plain ones; views that drop late scans re-derive the history of the pairs that those scans
  changed (`State.alt_hist`, cached per deployment and generation) and patch the open set with
  them. `known` values that no late scan or flag tells apart are one view (`State.kclass`).
  `known` equal to the highest accepted day is the plain view.
* **Reads of the past are indexed.** Each deployment keeps its exposure intervals as one sorted
  list of open/close events plus a checkpoint of the open set every 128 events
  (`State.open_dep`); a read of any `as_of` replays at most 128 events per deployment, a
  `GET /exposures` stops after `limit + 1` rows and a `GET /summary` is one pass over the open
  exposures. Cold, on 300 deployments / 54,000 pairs / 724,000 intervals / 25,000 open
  exposures (in-process, one request): exposures about 1 ms, summary 4-8 ms. A change of a
  pair's intervals edits the events in place; more than six pairs of one deployment in one
  request rebuild that deployment's list. Checkpoints are built at start and after an import
  (start-to-healthy and import cost about 0.4 s more at that volume).
  A `known` view that drops late scans uses the deployment's history without them
  (`State.alt_hist`): only the pairs that differ are kept (per package, so an advisory change
  derives that package again), the open set is patched with them, and a scan of a day after
  the day read changes nothing about it, so the set left out depends on `known` only.
  The views without the late scans, one for every `known` that tells them apart, are derived
  when a late scan is accepted (and a package again when an advisory on it changes), so a read
  finds them ready. In-process, one client, on the setup of the verifier's `load_check.py`
  (300 deployments, 538 advisories, 150 days, then late scans, acceptances and amendments, then
  a late scan on each of the 300 deployments): 72 distinct cold `known`/`as_of` reads
  (`/exposures?limit=500` and `/summary`) took 641 ms in total, max 32 ms each; a late scan takes
  8-14 ms to accept, an amendment of ranges about 23 ms. Entries are derived on first use after
  a later scan of the deployment, and when more than six distinct `known` classes exist. The
  server sets the thread switch interval to 0.5 ms (`sys.setswitchinterval`; with the default 5 ms
  and 50 clients in flight the worst request of a cold read class took 1.0 s, now 0.4 s), freezes
  what it loaded and collects garbage rarely (`gc.freeze`, `gc.set_threshold` in
  `app/server.py`): a full collection of the loaded state paused requests for about 0.45 s.
* **Acceptances.** `POST /acceptances` stores `(deployment, advisory, from=day, until)`; an
  exposure is accepted on the days `from..until` of any acceptance of the pair (also a later
  exposure of the same pair). Accepted: `overdue` false, weight 0, `accepted_until` = highest
  `until` covering the day read. `open_exposures` and `exploited_open` still count it. The planner
  leaves accepted-on-the-plan-day exposures off its list (and so off rule 4).
* **Failed upgrades.** Nothing assumes an upgrade happened: a plan changes nothing, and a scan
  that reports what the deployment ran before is accepted and only moves `last_scan_day`.
* **Upgrades.** `POST /_test/import` takes this service's documents (`exposure-stage4-state`,
  version 4), the stage-3 service's (`exposure-stage3-state`), the stage-2 service's and the
  stage-1 service's. The v4 document carries every request with its `seq`, the scans' `hw`,
  amendments, withdrawals, flags (`flag_day` = request day, `exploited_day` = `since`),
  acceptances, the `as_of` floor and the **scan floor**. Documents of older services: no
  amendments / withdrawals / acceptances, nothing late, the scan floor is the document's highest
  day: a scan below it is `409 stale_time` and `known` below it is `422` (`as_of` floors as
  before). Exposures are derived from the scans and advisories of the document (a stage-3
  document's `exposures` list is checked against what is derived). Completed responses are
  replayed byte for byte from what is stored (nothing is re-rendered, so no new field appears in
  a replayed old response).

## Assumptions of stage 4 (where the specification is silent; all reversible)

* **A1** a late scan may report a release dated after the scan's day (`unknown_release` is judged
  when the scan is accepted).
* **A2** order of the `409`s on advisory requests (after `stale_time`): `withdrawn`, then
  (flag only) `already_exploited`, then `before_publication`. `422` for the body (including
  `since`) comes first; an unknown advisory in the path is `404` before the body.
* **A3** an amendment applies field by field: an omitted `ranges` / `severity` keeps the last
  value; an amendment that changes nothing is accepted and still sets `amended_day`.
* **A4** accepted exposures are counted in `open_exposures` and (if exploited) in `exploited_open`,
  not in `overdue`, and weigh 0.
* **A5** floors: after importing a document of an older service a scan with a day below the
  document's highest day is `409 stale_time` and `known` below it is `422`, for stage-1/2 documents
  as well (the specification only says it for stage 3).
* **A6** an acceptance of a withdrawn advisory is `409 not_exposed` (there is no exposure).
* **A7** `known` is not part of `GET /deployments/{id}` (the parameter is ignored there).
* **A8** an `exploited` flag with `since` is a fact from day `since` on, whatever its request
  day: `as_of=D` shows the advisory exploited when `since <= D` (also when the flag was made
  after `D`), and `known=K` knows the flag when its request day is at most `K`.
* **A9** the export of this service has no `exposures` list: the exposures are derived on import.
* **A10** `GET /_test/export` of a service that accepted late scans keeps their order of
  acceptance (`seq`), so import restores `known` answers exactly.
* **A11** check order for `POST /acceptances`: token, caller, body (`422`, ids must be well formed),
  repeated key, `stale_time`, then `404` (unknown deployment / another team's), then `409 not_exposed`.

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

## Limits observed (stage 3 maximum volume, local subprocess, one run; stage 4 numbers below)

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

### Stage 4 (same fleet, local subprocess, Windows host, Python 3.15, one run; `tests/loadtest.py`)

The stage-3 fleet above plus: 300 severity amendments, 100 range amendments (to "everything"),
30 withdrawals, 120 flags with `since`, 3,000 acceptances requested (2,843 were exposed and
accepted), 1,000 late scans (1 to 14 days back, about half dropping a package), then reads
of every kind. Start to healthy 0.54 s (empty); 54,000-scan export 0.63 s, import 2.1 s.
Latency of one request at a time (seconds; p50 / p95 / p99 / max):

| class | n | p50 | p95 | p99 | max |
|---|---|---|---|---|---|
| acceptance | 3000 | 0.005 | 0.026 | 0.033 | 0.052 |
| amendment (severity) | 300 | 0.004 | 0.025 | 0.028 | 0.035 |
| amendment (ranges) | 100 | 0.006 | 0.026 | 0.036 | 0.036 |
| withdrawal | 30 | 0.006 | 0.031 | 0.033 | 0.033 |
| flag with `since` | 120 | 0.004 | 0.026 | 0.033 | 0.035 |
| late scan | 1000 | 0.006 | 0.028 | 0.033 | 0.048 |
| scan | 5949 | 0.008 | 0.029 | 0.041 | 0.071 |
| plan (180 plans, 40 slots) | 180 | 0.178 | 0.394 | 0.553 | 0.618 |
| `GET /exposures?as_of=` (cold, before the index) | 8 | 0.020 | 0.043 | 0.043 | 0.043 |
| `GET /summary?as_of=` (cold, before the index) | 8 | 0.023 | 0.038 | 0.038 | 0.038 |
| `GET /exposures?as_of=&known=` (cold, late scans dropped, before the index) | 23 | 0.012 | 0.086 | 0.104 | 0.104 |
| `GET /summary?as_of=&known=` (cold, before the index) | 23 | 0.023 | 0.052 | 0.068 | 0.068 |

With 50 client threads in one Python process reading in a tight loop (new connection per
request) every read class sat at p50 0.3-0.8 s, p99 1.0-1.4 s, max 1.4 s: that is 50 requests
queued behind each other (each costs 5-25 ms of service time, one lock) plus the load generator
sharing the CPU; it is not the cost of one read.
`tests/memtest.py` (300 deployments x 180 days x 30 random packages = 54,000 scans, every scan
changing most versions): 463 MiB traced, process RSS 548 MiB, export 4.0 s / 236 MiB of JSON.
