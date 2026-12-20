# Stage 3 verifier checks — traceability (written from stage-3.md + requirements.md BEFORE reading any candidate source)
Run: see run.sh. Result column is filled per candidate revision in the report; `-` = not yet run.
| Req (spec clause) | Check(s) | Result |
|---|---|---|
| R1 requires validation (<=10, same eco, not own, once, ranges in eco order, unknown fields/types/null) | test_requires RQ1-RQ4 | - |
| R2 release record shows requires; 409 by same-version class; round trip | RQ1, RQ5, RQ7 (retry), RQ8 (export/import), IM3 (stage-2 replay without requires) | - |
| check order with requires (S1 §4 / D1) | RQ6 | - |
| R3 requires/holds definitions; release found by same-version class | VIA5, VIA6, VIA13, PL5, PL6 | - |
| R4 via: chain, diamond, two roots, order, cycle, absent, version change, rescan, per-deployment, ecosystem isolation, all read paths, random graphs | test_via VIA1-VIA16, VIA20 (30 seeds vs model3.via) | - |
| R5 plan rule 3 (a)(b) + rule 4 set search; spec worked example; slots sharing | test_plans3 PL1-PL9 (exact), PL10 (exhaustive oracle, 40 seeds x 4 slot sizes) | - |
| R9 starting policy (walk + minimal set) | PL11 (exact plan equality with model3.policy_plan where the minimal set is unique), PL1, PL9 | - |
| PL12 one plan per day / idempotency / slots range | PL12 | - |
| R6 as_of validation, ceiling, order, reset | test_asof AS4-AS8 | - |
| R6 invariants I1/I2 over randomized histories (incl. changes, scans, exploits, plans, freezes, yanks, requires) | AS1 (8 seeds, 6 paths x each active day, byte-identical), AS2 | - |
| R7 as_of semantics: open/close, same-day open+close, close+reopen, advisory publication, overdue boundary, exploited, criticality/windows, last_scan_day, via/version then, query params, gap days | AS3 (derived), AS10-AS22 | - |
| R8 stage-2 export import (real 66817c7 service), floor, replay, quarter, floor kept by stage-3 export; stage-1 doc import; invalid docs | test_import3 IM1-IM10 | - |
| R10 S1/S2 contracts | s1_regression (S1 suite, additive `via`/`requires: []` ignored), s2_regression (versions, plans, dashboard) | - |
| NFR durability (kill -9) incl. as_of history | test_durability K1, K2 (CAND_DIR or docker) | - |
| NFR load max volume + 50 concurrent, <1 s: as_of reads, /exposures with via, /plans | test_load L1 (LOAD=1, heavy slot) | - |
| R11 deliverable / Docker / official harness | NOT covered by verifier (Reviewer owns docker build + official harness) | n/a |
Model self-check: test_model_selftest (oracle reproduces the stage-3 worked example) — passes offline.
Known assumptions flagged in checks: entries with an `ecosystem` key in requires => 422 (D2); as_of text forms "+1"/"01" not probed; `as_of` floor also for stage-1 documents (D12, not asserted for 'below floor' on stage-1 import).
