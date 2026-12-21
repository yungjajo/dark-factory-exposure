# Reviewer traceability — Exposure Stage 4 (spec-first; written before any candidate source was read)

Black-box over HTTP (`BASE_URL`, default http://127.0.0.1:18080).  Written from `stage-1..4.md` and the architect's
requirements note (R1-R16, K1-K5, D1-D17).  Independent oracles: `lib.py` (version order, stage-2 spec), `model3.py`
(exhaustive rule 3/4 + policy oracle, stage-3 review), `model4.py` (replay model of the S4 read model: moments, `known`
cutoff, amendments, withdrawals, since, acceptances, late scans), `hist4.py` (random history driver in lockstep with the model).
`check_model_vs_stage3.py` validated model4 + driver against the REAL frozen stage-3 service (5 random histories, every `as_of`,
exposures + summary: identical modulo the stage-4 fields) before any candidate was run.

Run (service already listening on BASE_URL):
`BASE_URL=... python -B -m unittest test_validation4 test_moments test_random4 test_plans4`   (`SEEDS`, `NOPS`, `PAIRS`, `PSEEDS` scale the random runs)
`BASE_URL=... python -B -m unittest test_import4`    (starts frozen stage-1/2/3 trees natively, new temp data dirs; ports 18311-18313)
`TREE=<stage-4 dir> python -B -m unittest test_durability4`   (starts the candidate natively, kill -9; ports 18314-18315)
`BASE_URL=... python -B run_regression.py 1 2 3`   (earlier reviewer suites, R14; failures triaged by hand)
`python -B docker_checks.py <stage-4 dir> <host-port>`  (docker build/run, health, suites, SIGKILL durability, max-volume timings; heavy slot only)

| Req | Requirement | Check(s) | Result |
|---|---|---|---|
| R1 | amendment endpoint: auth, path 404, body table, `ranges` per ecosystem, field-wise values, key required, replay/reuse, stale, 422<stale<state order | test_validation4.TestAmendmentValidation (R1_*) | PASS on C5 4fc42f88 |
| R2 | withdrawal: body, 409 withdrawn for amend/withdraw/flag, exposures close, replay | test_validation4.TestWithdrawal; test_moments.TestAdvisoryMomentsAndWithdrawal | PASS on C5 4fc42f88 |
| R3 | advisory record always carries `amended_day`, `withdrawn_day` (POST/GET/amend/withdraw/flag, imports) | test_validation4 (R3), test_random4 (record == model on every op), test_import4 | PASS on C5 4fc42f88 |
| R4 | `since` validation (0..day, types), `before_publication`, `exploited_day`, weights x10 from `since`, `known` of a late flag | test_validation4.TestSince; test_moments.TestExploitedSinceWeights, TestKnown | PASS on C5 4fc42f88 |
| R5 | exposures by moment (late scan, same-day order, close-reopen, narrow-widen, before publication) | test_moments (Moments*, TestLateScans); test_random4 vs model4 | PASS on C5 4fc42f88 |
| R6 | `fix_by` read-time from severity on the day read; overdue; weight with criticality of the day | test_moments.TestFixByIsReadTime; test_random4 | PASS on C5 4fc42f88 |
| R7 | late scans: highest-14 boundary, other requests strict, `last_scan_day`, same-day wins by acceptance order, highest unchanged | test_validation4.TestLateScanValidation; test_moments.TestLateScans, TestMomentOrderInsideADay | PASS on C5 4fc42f88 |
| R8 | `known`: range, types, repeated, without `as_of`, auth order, composition with limit/after/filters, team scoping; semantics | test_validation4.TestKnownValidation; test_moments.TestKnown; test_random4 (every (as_of, known) pair vs model) | PASS on C5 4fc42f88 |
| R9 | acceptances: auth/ownership 404, body table, `not_exposed` cases, idempotency, stale, day rise | test_validation4.TestAcceptanceValidation | PASS on C5 4fc42f88 |
| R10 | accepted: `accepted_until` (highest covering), overdue false, weight 0, summary accounting, later exposure of the pair, `known` | test_moments.TestAcceptedRisk; test_random4 | PASS on C5 4fc42f88 |
| R11 | failed upgrades: plan changes nothing; identical scan accepted; same upgrade proposed again | test_plans4.TestFailedUpgrades | PASS on C5 4fc42f88 |
| R12 | import of real stage-3 / stage-2 / stage-1 documents: state, new fields null, byte-exact replays, scan floor, `known` floor, quarter continues; v4 round trip | test_import4 | PASS on C5 4fc42f88 |
| R13 | starting policy + rules 3/4 with acceptances, new ranges/severity, withdrawals, since, late scans (exhaustive oracle, policy equality when no set step); no stale memory (plan after every kind of state change) | test_plans4 (hand + TestRandomPlans: plan every 6 requests of random histories) | PASS on C5 4fc42f88 |
| R14 | S1-S3 contracts: earlier reviewer suites vs stage 4 | run_regression.py | PASS on C5 4fc42f88 |
| R15 | durability: `known`/as_of answers byte-identical after kill -9 (x3), replays, late scans/amendments/acceptances/since | test_durability4; docker_checks.durability; test_import4.TestStage4RoundTrip (export/import) | PASS on C5 4fc42f88 |
| R16 | Dockerfile, RUN.md, docker build/run, official harness stage 4 from a clean clone | docker_checks.py; official harness stage 4 clean clone | PASS on C5 (stages 1-4 pass, highest contiguous 4, exit 0); docker build/health/5 suites/SIGKILL durability PASS |
| K1 | live answer captured before the first later-day request == later `as_of=K&known=K` | test_moments.TestKnown.test_K1; test_random4 (captures every 9 ops) | PASS on C5 4fc42f88 |
| K2 | `known<highest` answers frozen under every later request kind; survive restart/export/import | test_moments.TestKnown.test_K2; test_random4 (two snapshots per history); test_durability4; test_import4 | PASS on C5 4fc42f88 |
| K3 | `known=highest` == no `known` | test_moments.TestKnown.test_K3; test_random4 | PASS on C5 4fc42f88 |
| K4 | `known` ignores requests accepted after the cutoff even with day <= known | test_moments.TestKnown.test_K4*; test_random4 | PASS on C5 4fc42f88 |
| K5 | no-new-feature equivalence with the stage-3 service | verifier's differential (W2); reviewer: check_model_vs_stage3.py (model only) and run_regression.py | reviewer: model validated vs real stage-3; stripped-field reruns of my S2/S3 suites PASS on C5; builder test_stage4_diff 4/4; verifier diff_k5 13/13 PASS on C5 |
| NFR | 1 s budgets at max volume incl. late scans, amendments, acceptances, `known` cold reads, 50 concurrent mixed | docker_checks.perf (heavy slot) | PASS on C5 4fc42f88 |

## Interpretations that go beyond the spec text (checked, but a failure there is a decision-level finding)
* `exploited` is judged on the advisory's current `exploited_day` <= day read (so a flag with `since` shows from `since` for plain `as_of` reads; `known` excludes the flag unless it was accepted before the cutoff). Spec: "§7 exploited_day becomes `since`" + S3 "exploited is whether exploited_day <= as_of". (architect R4)
* `null` for `ranges`/`severity`/`since` is `422`; an amendment keeps the omitted field's last value (D4).
* Order of 409s on advisory endpoints (D5) is only asserted where unambiguous (422 < stale < state; withdrawn on amend/withdraw/flag).
* `not_exposed` for a withdrawn advisory (D8/A6); `known` on `GET /deployments/{id}` not tested (A7).
* Scan floors and `known` floors for stage-1/2 documents (D10/A5) are asserted in test_import4.TestStage1Import/TestStage2Import (decision-level).
* A late scan reporting a release dated after the scan (D3/A1) is not exercised by the random histories (all releases are dated 0 or by `tick`).

## Not covered by an automated check
* Dashboard rendering (contract unchanged; stage-2 test_dashboard re-run only if the candidate touches it).
* Acceptance body id-pattern validation (`deployment_id`/`advisory_id` charset/length) — spec silent for body ids; only type errors are asserted.

## Results on C5 `4fc42f88b115b503a076fc0f7feb1bdc66a55b8a` (reviewer slot 9)
* Native: validation 48, moments 41, imports 28, random 60 seeds x 160 ops + interleaved-read histories, planner oracle (293/300 exact, 7 need a set step), durability, floors, snapshot/compaction, stripped-field S2/S3 reruns: all PASS.
* Docker (`docker_checks.py`, `--cpus 2 --memory 3g`): build, health, 5 suites, SIGKILL durability, max-volume timings PASS; the first run's final step `POST /_test/import` timed out at the 10 s client timeout while the host was heavily loaded (releases worst 0.74 s vs 0.015 s later); a rerun of the perf part with an idle host passed everything (50-way reads max .280 s, mixed max .257 s, concurrent plans max .373 s, import 0.98 s).
* F2 probe (own generator, 72 distinct cold `known`/`as_of` pairs x exposures+summary): solo max .024-.028 s; 49 in flight max .190/.213 s.
* memtest (54,000-scan worst case): traced 833 MiB, process RSS 961 MiB (with tracemalloc overhead).
* plan_stress: 60 plans, slowest 0.196 s, time valve never fired.
* Official harness: stages 1-4 pass.
