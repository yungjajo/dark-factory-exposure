# Reviewer traceability — Exposure Stage 2, candidate 66817c737866829d8cb7173ab8821db8f16867bd

Checks are black-box over HTTP (`BASE_URL`, default http://127.0.0.1:18080) and were written from `stage-2.md`
before the candidate was read (reviewer/stage-2-checks 3420fec; later additions are noted in the git log).
Run: `BASE_URL=... python -B -m unittest test_versions test_ecosystems test_yanks_freezes test_plans test_concurrency_s2`,
`STAGE1_URL=<stage-1 service built from 2eda75d> python -B -m unittest test_import_stage1`,
`python -B check_fingerprint.py <stage-1 dir> <stage-2 dir>`, dashboard: `python -B -m unittest test_dashboard`
(needs Playwright; WSL venv), `python -B docker_checks.py <stage-2 dir> <port> [<stage-1 dir> <port2>]`.

Test-side bugs found while triaging the first run against the candidate (all mine, none a candidate defect):
wrong expectations for the starting-policy tie-break (advisory id order), a plain version `2.0` that is not a plain
version, releases at a day below the highest accepted day, `wait_for_function` blocked by the page's strict CSP.

| Req | Requirement | Checks | Result @ 66817c7 (native process) |
|---|---|---|---|
| R1 | ecosystem is part of package identity; default plain; other value 422 | test_ecosystems.TestIdentity, test_versions.TestUnknownEcosystem | pass |
| R2 | every record carries ecosystem | test_ecosystems.TestShapesAndOrder.test_R2_* | pass |
| R3 | deployment `packages` order (ecosystem, name) as strings | TestShapesAndOrder.test_R3_* | pass |
| R4 | `/exposures?ecosystem=` (+ deployment_id/limit/after, 422 on others) | TestExposureFilter | pass |
| R5 | per-ecosystem syntax (valid/invalid vectors, 64-char limit, non-strings), total order of every pair, range bounds in advisory ecosystem, introduced < fixed | test_versions.TestSyntax, TestOrderViaRanges (4 ecosystems, all pairs through advisories+scans) | pass |
| R6 | same version = neither older: already_released, unknown_release, yank, ranges, newer-than-running, slot identity | test_versions.TestSameVersion, test_plans.test_R8_same_version_class_*, test_R8_not_newer_by_class_* | pass |
| R7 | texts kept as written (release, ranges, scan, exposure, export/import) | TestSameVersion.test_records_keep_text_*, test_text_survives_import_export | pass |
| R8 | slots: shared per non-plain package/version, plain one each, rules 3/4 count slots | test_plans.TestSlots, check_plan invariants (rule 3, rule 4) | pass |
| R9 | yanks: contract, auth, idempotency, order, effect on plans | test_yanks_freezes.TestYanks, test_plans.TestYankFreezeInPlans, test_concurrency_s2 | pass |
| R10 | freezes: contract, 404 rules, inclusive days, union, effect on plans | test_yanks_freezes.TestFreezes, TestYankFreezeInPlans | pass |
| R11 | stage-1 import: state, replay byte-for-byte, key reuse 409, tokens, quarter continues, invalid docs; stage-2 round trip | test_import_stage1 (real stage-1 service from the frozen tree), check_fingerprint.py | pass (fingerprint AST identical) |
| R12 | dashboard | test_dashboard (static + Playwright, 3 viewports, screenshots inspected, large-day exactness) | pass |
| R13 | starting policy | test_plans.TestRandomizedPlans (14 random fleets x 3 plans, all ecosystems, yanks, freezes, exploited; invariants + exact policy match) | pass |
| R14 | stage-1 contracts | qa/stage-1/reviewer suites run against stage-2: test_state_concurrency 16/16, test_policy 1/1, test_contract 40/44 and test_domain 31/35 — the 8 failures are all the new `ecosystem` key that stage 2 requires in release/advisory/package/plan/exposure records (no other difference) | pass (expected shape change only) |
| R15 | stage-1/ untouched | `git diff --exit-code 2eda75d <sha> -- stage-1/` | empty |
| NFR | durability (SIGKILL), 1 s budget at max volume, healthy < 60 s, no outbound | docker_checks.py | see decision message |

Not covered by an automated check: browser matrix beyond Chromium; screen-reader behaviour; CSP is only reviewed in
code (`server.py`) and by the strict-CSP effect on the test tooling.
