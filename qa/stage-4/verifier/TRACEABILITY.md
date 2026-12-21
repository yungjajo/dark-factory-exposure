# Verifier traceability, Exposure stage 4 (candidate C5 4fc42f88b115b503a076fc0f7feb1bdc66a55b8a)
Checks: oracle_check.py (O), diff_k5.py (D, K5 + imports), load_check.py (L). Results are from the extract of C5; stage-1/2/3 diff vs 0a7efa1 empty.

| Requirement | Check | Result |
|---|---|---|
| R1 amendments (field-wise, amended_day) | O: random amendments, model compare | pass |
| R2 withdrawal, 409 withdrawn | O: withdraw/amend/flag after withdrawal, status predicted | pass |
| R3 amended_day/withdrawn_day fields | O + D (stripped) | pass |
| R4 since flag, before_publication, exploited_day | O: since flags, status + as_of exploitation | pass |
| R5 exposures by moment, opened_day | O: all (as_of, known) pairs vs independent model | pass, ~116k comparisons (6 seeds on C5) |
| R6 fix_by at read time | O: severity amendments, rows compare | pass |
| R7 late scans, highest-14 boundary | O: late scans, 409 stale_time at highest-15 | pass |
| R8 known / as_of | O: all pairs; 422 table (no as_of, known<as_of, >highest, non-integer, empty) | pass |
| R9 acceptances, not_exposed | O: statuses predicted from the model | pass (only team/ops 403/404 order not covered: reviewer) |
| R10 accepted_until, weight 0, not overdue | O: rows + summary | pass |
| R11 failed upgrades | not checked by me (reviewer/builder suites) | gap |
| R12 import of stage-1/2/3 exports | D --stage 1,2,3: reads, byte-identical replay, floors | pass, 13/13 |
| R13 starting policy / planner | not checked by me (plans only exercised, quality not judged) | gap: reviewer planner oracle |
| R14 S1-S3 contracts | D K5 differential, 0 diffs over about 6,000 request pairs | pass |
| R15 durability (kill -9, known views, replay) | O: byte-identical after kill -9 and export/reset/import | pass |
| R16 Dockerfile/RUN.md | not checked by me (reviewer: docker + harness) | gap |
| K1 live capture vs as_of=K&known=K | O | pass |
| K2 freeze of known views | O (also after kill -9 and import) | pass |
| K3 known=highest equals no known | O | pass |
| K4 known ignores later-accepted requests | O (late scans accepted after cutoff) | pass |
| K5 equivalence with stage-3 | D | pass |
| NFR 1 s per request, 50 in flight, max volume | L seeds 7 and 8 (all classes plus late-scan known probe) | pass, max .715 s (C5); C1-C4 findings F1-F3 closed |
| Not covered | ecosystems other than plain and `requires` in the oracle (D covers via K5); D3/A1 release-after-scan | gap |
