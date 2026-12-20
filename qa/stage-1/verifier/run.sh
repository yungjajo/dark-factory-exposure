#!/bin/sh
# usage: EXPOSURE_BASE=http://127.0.0.1:PORT [EXPOSURE_CONTAINER=name] sh run.sh
cd "$(dirname "$0")"
PYTHONDONTWRITEBYTECODE=1 python -B -m unittest -v test_contract test_model test_durability 2>&1
