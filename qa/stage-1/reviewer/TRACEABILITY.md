# Reviewer traceability — Exposure Stage 1, revision 2eda75d83bd7455ddcf0fbf2c6d68305e6c799ee

Checks live in this directory and are black-box over HTTP (`BASE_URL`, default http://127.0.0.1:18080).
Run: `BASE_URL=... python -B -m unittest test_contract test_domain test_policy test_state_concurrency`
and `python -B docker_checks.py <path to stage-1> <host port>` (build, SIGKILL durability, max-volume timing).

Result at 2eda75d (native server: contract 44/44, domain 35/35, policy 1/1, state+concurrency 16/16;
docker_checks 64 PASS / 0 FAIL; official harness stage 1: pass, 8 shipped tests passed).

| Req | Requirement | Checks | Result |
|---|---|---|---|
| R1 | §1 rules 1-5 | test_domain.TestPlans (rules 3,4 model checker + randomized), TestExposures (rules 2,5), test_S10_plan changes nothing | pass |
| R2 | §2 delivery | docker_checks (build, PORT=8080 mapping, healthy < 60 s: 0.2 s, 3 GiB / 2 CPU run) ; official harness build | pass; "no outbound at run time" and RUN.md wording checked by reading only |
| R3 | §2 durability | docker_checks: SIGKILL + start, state identical, replay after restart, 8 immediate kills, 526 acked writes under kill storm, 0 lost | pass |
| R4 | §3 days / stale_time | test_contract.TestDaysAndValidation, test_S3_concurrent_days_invariant | pass |
| R5 | §3 versions/names/ids | test_contract.TestVersionsAndNames (23 bad versions, numeric compare, range rules, names, ids) | pass |
| R6 | §4 contract/order | TestHealthReset, TestCallers (401<403<404<422), TestDaysAndValidation (422<reuse<stale<state) | pass |
| R7 | §5 auth, tokens | TestCallers (role matrix, team 404, rotation, token_taken incl. past tokens) | pass (feed/scanner rotation body is spec-ambiguous, A1; probed only the Builder's forms) |
| R8 | §6 releases | TestVersionsAndNames.test_S6 | pass |
| R9 | §7 advisories | test_S7_* | pass |
| R10 | §8 scans/changes | TestScans (replace, order, atomic unknown_release, changes validation) | pass |
| R11 | §9 exposures | TestExposures (lifecycle, fix_by tiers, overdue boundary, order, paging, has_more, filters, 404/422) | pass |
| R12 | §10 plans | TestPlans | pass |
| R13 | §11 weights, summary | TestSummary (exact weights, strict `>`, `<=` exploited, criticality change) | pass |
| R14 | §12 idempotency | TestIdempotency (all 7 endpoints, refusals, reuse, scope, replay before stale) | pass |
| R15 | §13 export/import | TestState (round trip, idempotency restored, invalid imports leave state, 10 s budget) | pass |
| R16 | §14 policy | test_policy (independent oracle, 12 random fleets, exact upgrade-set match) | pass (policy is optional per spec) |
| NFR1 | limits | docker_checks max volume: worst request 0.064 s; plan 0.035 s; export 0.21 s; import 0.41 s; 53 MiB RSS | pass |
| NFR2 | concurrency | TestConcurrency (50 in flight: same key, distinct keys, plans, advisories, day invariant, scans vs exposures) | pass |

No check, and why: loss quality beyond the §14 baseline (M2 not built; spec makes it optional);
real "no outbound network" enforcement (the harness network is not under my control).
