#!/bin/sh
# usage: EXPOSURE_BASE=http://127.0.0.1:PORT [EXPOSURE_S1_BASE=http://127.0.0.1:P1] [EXPOSURE_CONTAINER=name] [LOAD=1] sh run.sh
# dashboard checks need playwright: run with the WSL venv python (PYTHON=...), SHOT_DIR=<new dir>.
cd "$(dirname "$0")"
PY=${PYTHON:-python}
PYTHONDONTWRITEBYTECODE=1 $PY -B -m unittest -v test_versions test_plans test_import test_dashboard test_durability test_load 2>&1
