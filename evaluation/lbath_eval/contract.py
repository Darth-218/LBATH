"""Frozen constants from the SCORECARD-v1 contract.

Everything in this module is copied from `paper/method.md` and must not drift
from it. If a value here needs to change, the contract version has to be
bumped in `paper/method.md` (section 10), not edited quietly on one side.
"""
from __future__ import annotations

from pathlib import Path

CONTRACT_VERSION = "SCORECARD-v1"
SCHEMA_VERSION = 1
EVALUATOR_VERSION = "0.1.0"

# paper/method.md section 5
DEFAULT_ROLLOUTS = 5
MIN_ROLLOUTS = 3
BOOTSTRAP_RESAMPLES = 10_000
CONFIDENCE = 0.95

# paper/method.md section 4 -- the ladder is fixed; there is no partial-credit
# knob to tune per experiment.
CREDIT_EXACT = 1.00
CREDIT_CONTEXT = 0.50
CREDIT_TACTIC = 0.25
CREDIT_NONE = 0.00

# paper/method.md section 4: the temporal window is a per-dataset config field,
# so it belongs to the experiment configuration hash. This is the default the
# Chona-derived benchmark uses.
DEFAULT_TOLERANCE_S = 300

# paper/method.md section 3.5 -- provisional weights, frozen with R-20 (#26).
COST_MATRIX = {
    "c_false_negative": 10.0,
    "c_false_positive": 1.0,
    "c_action": 0.5,
}

# paper/method.md section 8 -- provisional bars, frozen with R-20 (#26).
# Every bar is checked against the interval's *lower* bound.
BARS = {
    "recall_graded": 0.60,
    "evidence_quality": 0.80,
    "per_tactic_recall": 0.50,
}

# paper/method.md section 3.6
DEFAULT_REVIEW_BUDGET = 50

EVALUATION_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = EVALUATION_DIR.parent
BUNDLE_SCHEMA_PATH = EVALUATION_DIR / "run_bundle.schema.json"
SCORECARD_SCHEMA_PATH = (
    REPO_ROOT / "artifacts" / "scorecard-v1" / "scorecard.schema.json"
)
HIDDEN_GROUND_TRUTH_DIR = EVALUATION_DIR / "hidden"

LEAKAGE_CHECKS = ("mount", "trace-grep", "tool-schema", "split-isolation")
