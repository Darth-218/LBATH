"""LBATH evaluator for the SCORECARD-v1 contract.

Entry points:
    from lbath_eval import load_bundle, load_ground_truth, build_scorecard

    bundle = load_bundle("run-bundle.json")
    gt = load_ground_truth("evaluation/hidden/<dataset>", bundle)
    scorecard = build_scorecard(bundle, gt)
"""
from .aggregate import Interval, bootstrap_interval, mean
from .bundle import BundleError, load_bundle, load_ground_truth
from .contract import CONTRACT_VERSION, EVALUATOR_VERSION
from .credit import GroundTruth, assign_credit
from .scorecard import ScorecardError, build_scorecard, validate_scorecard, write_scorecard

__all__ = [
    "BundleError",
    "CONTRACT_VERSION",
    "EVALUATOR_VERSION",
    "GroundTruth",
    "Interval",
    "ScorecardError",
    "assign_credit",
    "bootstrap_interval",
    "build_scorecard",
    "load_bundle",
    "load_ground_truth",
    "mean",
    "validate_scorecard",
    "write_scorecard",
]
