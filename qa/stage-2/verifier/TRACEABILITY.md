# Stage 2 verifier traceability (candidate 66817c737866829d8cb7173ab8821db8f16867bd)
| Req | Check | Result |
|---|---|---|
| R1 ecosystems/422/independent packages | test_versions V6,V7,V21,V30 | pass |
| R2 ecosystem beside every package record | V7,V22,V25,V28,V29, P1,Y1 | pass |
| R3 packages order eco,name | V25 | pass |
| R4 /exposures?ecosystem | V29 | pass |
| R5 syntax/order/64-char/bounds | V0-V5,V10-V13 (pair matrix per eco vs independent oracle), V26 | pass |
| R6 same-version everywhere | V20,V22,V23,V24,Y2,V26 | pass |
| R7 text as written | V22,V27,V28,P6, I2 | pass |
| R8 slot counting | SlotExample P1-P6, Randomized P10 seeds 1-12 | pass |
| R9 yanks | Y1-Y6 | pass |
| R10 freezes | F1-F10 | pass |
| R11 stage-1 import | test_import I1-I8 (real 2eda75d service, byte-for-byte replay) | pass |
| R12 dashboard | test_dashboard D1-D14 + screenshots | pass |
| R13 starting policy | Policy P11 seeds 1-12 (exact plan equality with my oracle) | pass |
| R14 S1 regression | s1_regression (70 tests, plain decoration stripped) | pass |
| NFR durability | test_durability K1,K2 (docker kill -s KILL x3 + write load) | pass |
| NFR load | test_load L1 (20 teams/300 deps/100 pkgs/3000 rel/600 adv/30 pkg/dep/180 days, 50 concurrent): max 0.385 s | pass |
| R15 stage-1 untouched | git diff --exit-code 2eda75d..66817c7 -- stage-1/ | empty |
Not covered: official harness (reviewer), multi-browser (Chromium only), contrast/axe audit (no axe offline).
