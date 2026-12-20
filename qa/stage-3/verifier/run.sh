#!/bin/sh
# usage: EXPOSURE_BASE=http://127.0.0.1:PORT [CAND_DIR=<stage-3 dir>] [LOAD=1] sh run.sh [light|all]
# light (default): model self-test, requires, via, plans, as_of, import (starts the real stage-1/2 services itself), S1/S2 regression
# durability needs CAND_DIR (or EXPOSURE_CONTAINER); load needs LOAD=1 and the architect's heavy slot. Dashboard needs playwright (PYTHON=...).
cd "$(dirname "$0")"
PY=${PYTHON:-python}
export PYTHONDONTWRITEBYTECODE=1
$PY -B -m unittest -v test_model_selftest test_requires test_via test_plans3 test_asof test_import3 test_durability test_load 2>&1
(cd s1_regression && $PY -B -m unittest -v test_contract test_model test_durability 2>&1)
(cd s2_regression && $PY -B -m unittest -v test_versions test_plans test_dashboard 2>&1)
