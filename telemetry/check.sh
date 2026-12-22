#!/usr/bin/env bash
set -euo pipefail

evaluator=$(cd "${1:?usage: bash telemetry/check.sh /path/to/evaluation}" && pwd)
cd "$(dirname "$0")/.."
python=${PYTHON:-python3}
"$python" -B artifacts/evidence-contract-v1/test_contract.py -v
"$python" -B -m unittest discover -s telemetry/tests -v
export PYTHONPATH="$evaluator${PYTHONPATH:+:$PYTHONPATH}"
"$python" -B artifacts/evidence-contract-v1/check_evaluator.py -v
"$python" -B -m telemetry.tests.check_evaluator -v
bash scripts/check.sh docs
