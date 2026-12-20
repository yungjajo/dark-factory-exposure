# Reviewer traceability — Exposure Stage 3 (spec-first; written before any candidate source was read)

Black-box over HTTP (`BASE_URL`, default http://127.0.0.1:18080).  Oracles: `lib.py` (version order, from stage-2.md),
`model3.py` (independent World model: requires/via, history snapshots, as_of views, exhaustive rule 3 / rule 4 oracle,
D8 policy oracle).  Run:
`BASE_URL=... python -B -m unittest test_requires test_asof_validation test_via_asof test_plans3 test_import`
(`SEEDS=n` random histories, `RAND=n` random plan worlds); `python -B docker_checks.py <stage-3 dir> <port>` for docker,
durability and max-volume timings.  test_import starts the frozen stage-1/ and stage-2/ trees natively (new temp dirs).

| Req | Requirement | Check(s) | Result @ candidate |
|---|---|---|---|
| R1 | `requires` validation (0..10, package name, same eco, not self, no duplicates, range syntax per ecosystem, introduced < fixed, unknown fields / types / null / >10 = 422; required package need not have a release) | test_requires.TestInvalid, TestShape.test_R1_* | pending |
| R2 | release record always shows `requires` as published; 409 by same-version class whatever requires say; 422 before 409; idempotent replay / key reuse; export/import | test_requires.TestShape, TestOrderAndIdempotency; test_import.TestStage3RoundTrip | pending |
| R3 | "requires"/"holds" (absent = does not hold; release found by same-version class) | test_via_asof.TestViaScenarios (same-version class, requirement that does not hold, absent), test_plans3.TestRule3Requirements | pending |
| R4 | `via` (diamond, chain, cycle, absent, version change, scan replacing everything, ecosystems, string order, no repeats) | test_via_asof.TestViaScenarios (hand-written expectations) + TestRandomHistories (model) | pending |
| R5 | plan rule 3 (requirements, one unit) and rule 4 (sets of one deployment); worked example 3 slots / 2 slots; never libz 2.0.0 | test_plans3.TestWorkedExample, TestRule3Requirements, TestRandomWorlds (exhaustive oracle) | pending |
| R6 | `as_of` range, order of checks, auth, repeated/empty values, reset; I1, I2 | test_asof_validation; test_via_asof.TestRandomHistories (I1/I2 on every active day, model on every day) | pending |
| R7 | as_of views: exposures/version/via/exploited/overdue, summary weights at that day, deployment criticality/windows/scan/last_scan_day; open/close/reopen, same-day open+close | test_via_asof.TestAsOfScenarios + TestRandomHistories | pending |
| R8 | stage-2 export import (real stage-2 service at the frozen tree): state, byte-exact replays, quarter continues, as_of floor; stage-1 import still works | test_import.TestStage2Import, TestStage1Import | pending |
| R9 | starting policy (D8) | test_plans3.TestRandomWorlds (exact match when no set step is needed; rules otherwise) | pending |
| R10 | S1/S2 contracts: stage-2 reviewer suites and fingerprint run against stage 3 (expected differences: `requires`, `via`) | qa/stage-2/reviewer suites, triaged | pending |
| R11 | Dockerfile, RUN.md, docker build/run, official harness stage 3 | docker_checks.py, official harness | pending |
| NFR | healthy < 60 s, kill -9 durability (requires, as_of), 1 s budgets at max volume incl. 50 concurrent, no outbound | docker_checks.py | pending |

Decisions D1-D15 of the architect's note that go beyond the spec text (checked, but a failure there is a decision-level
finding, not a spec violation): as_of floor after a stage-1 document import (D12); floor kept by a stage-3 export;
missing `introduced`/`fixed` keys in a requirement range = 422 (S1 §4 "a missing field").

Not covered by an automated check: dashboard rendering (dashboard unchanged; stage-2 test_dashboard re-run only if the
candidate touches it), policy equality when a set step is needed (tie-break is free), exhaustive search beyond the
small oracle instances (planner stress at 30 packages is timing only).
