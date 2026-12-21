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
| R1 | amendment endpoint: auth, path 404, body table, `ranges` per ecosystem, field-wise values, key required, replay/reuse, stale, 422<stale<state order | test_validation4.TestAmendmentValidation (R1_*) | pending candidate |
| R2 | withdrawal: body, 409 withdrawn for amend/withdraw/flag, exposures close, replay | test_validation4.TestWithdrawal; test_moments.TestAdvisoryMomentsAndWithdrawal | pending |
| R3 | advisory record always carries `amended_day`, `withdrawn_day` (POST/GET/amend/withdraw/flag, imports) | test_validation4 (R3), test_random4 (record == model on every op), test_import4 | pending |
| R4 | `since` validation (0..day, types), `before_publication`, `exploited_day`, weights x10 from `since`, `known` of a late flag | test_validation4.TestSince; test_moments.TestExploitedSinceWeights, TestKnown | pending |
| R5 | exposures by moment (late scan, same-day order, close-reopen, narrow-widen, before publication) | test_moments (Moments*, TestLateScans); test_random4 vs model4 | pending |
| R6 | `fix_by` read-time from severity on the day read; overdue; weight with criticality of the day | test_moments.TestFixByIsReadTime; test_random4 | pending |
| R7 | late scans: highest-14 boundary, other requests strict, `last_scan_day`, same-day wins by acceptance order, highest unchanged | test_validation4.TestLateScanValidation; test_moments.TestLateScans, TestMomentOrderInsideADay | pending |
| R8 | `known`: range, types, repeated, without `as_of`, auth order, composition with limit/after/filters, team scoping; semantics | test_validation4.TestKnownValidation; test_moments.TestKnown; test_random4 (every (as_of, known) pair vs model) | pending |
| R9 | acceptances: auth/ownership 404, body table, `not_exposed` cases, idempotency, stale, day rise | test_validation4.TestAcceptanceValidation | pending |
| R10 | accepted: `accepted_until` (highest covering), overdue false, weight 0, summary accounting, later exposure of the pair, `known` | test_moments.TestAcceptedRisk; test_random4 | pending |
| R11 | failed upgrades: plan changes nothing; identical scan accepted; same upgrade proposed again | test_plans4.TestFailedUpgrades | pending |
| R12 | import of real stage-3 / stage-2 / stage-1 documents: state, new fields null, byte-exact replays, scan floor, `known` floor, quarter continues; v4 round trip | test_import4 | pending |
| R13 | starting policy + rules 3/4 with acceptances, new ranges/severity, withdrawals, since, late scans (exhaustive oracle, policy equality when no set step); no stale memory (plan after every kind of state change) | test_plans4 (hand + TestRandomPlans: plan every 6 requests of random histories) | pending |
| R14 | S1-S3 contracts: earlier reviewer suites vs stage 4 | run_regression.py | pending |
| R15 | durability: `known`/as_of answers byte-identical after kill -9 (x3), replays, late scans/amendments/acceptances/since | test_durability4; docker_checks.durability; test_import4.TestStage4RoundTrip (export/import) | pending |
| R16 | Dockerfile, RUN.md, docker build/run, official harness stage 4 from a clean clone | docker_checks.py; official harness (needs architect slot) | pending |
| K1 | live answer captured before the first later-day request == later `as_of=K&known=K` | test_moments.TestKnown.test_K1; test_random4 (captures every 9 ops) | pending |
| K2 | `known<highest` answers frozen under every later request kind; survive restart/export/import | test_moments.TestKnown.test_K2; test_random4 (two snapshots per history); test_durability4; test_import4 | pending |
| K3 | `known=highest` == no `known` | test_moments.TestKnown.test_K3; test_random4 | pending |
| K4 | `known` ignores requests accepted after the cutoff even with day <= known | test_moments.TestKnown.test_K4*; test_random4 | pending |
| K5 | no-new-feature equivalence with the stage-3 service | verifier's differential (W2); reviewer: check_model_vs_stage3.py (model only) and run_regression.py | partially (verifier owns) |
| NFR | 1 s budgets at max volume incl. late scans, amendments, acceptances, `known` cold reads, 50 concurrent mixed | docker_checks.perf (heavy slot) | pending |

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
* Official harness stage 4 (reviewer runs it from a clean clone after the architect grants the heavy slot).
