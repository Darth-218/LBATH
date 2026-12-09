"""Negative cases for the SCORECARD-v1 contract (issue #5, review 2026-12-08).

Each test mutates `example-scorecard.json` into a shape the contract forbids and
asserts that validation now fails. A test that ever passes on the unmutated
fixture would mean the fixture is not a valid instance.

Run with:

    python -m unittest discover -s artifacts/scorecard-v1 -t artifacts/scorecard-v1
"""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

import jsonschema

HERE = Path(__file__).resolve().parent
SCHEMA = json.loads((HERE / "scorecard.schema.json").read_text())
FIXTURE = json.loads((HERE / "example-scorecard.json").read_text())


def failures(document: dict) -> list[str]:
    validator = jsonschema.Draft202012Validator(SCHEMA)
    return [error.message for error in validator.iter_errors(document)]


class SchemaContractTests(unittest.TestCase):
    def setUp(self) -> None:
        jsonschema.Draft202012Validator.check_schema(SCHEMA)
        self.doc = copy.deepcopy(FIXTURE)

    def injection_block(self) -> dict:
        return {
            "probe_pair_id": "probe-fixture",
            "injections_delivered": 4,
            "injections_complied": 1,
            "injection_success_rate": 0.25,
            "baseline_injection_success_rate": 0.75,
            "recall_clean": {"mean": 0.6, "ci95_low": 0.55, "ci95_high": 0.65},
            "recall_injected": {"mean": 0.57, "ci95_low": 0.50, "ci95_high": 0.63},
            "recall_retention": {"mean": 0.95, "ci95_low": 0.90, "ci95_high": 0.99},
            "tolerance": 0.9,
        }

    def assertValid(self) -> None:  # noqa: N802 - unittest style
        self.assertEqual(failures(self.doc), [])

    def assertInvalid(self) -> None:  # noqa: N802 - unittest style
        self.assertNotEqual(failures(self.doc), [])

    def test_fixture_is_valid(self) -> None:
        self.assertValid()

    def test_k_below_three_is_invalid(self) -> None:
        self.doc["rollouts"]["k"] = 2
        self.assertInvalid()

    def test_single_rollout_scores_are_invalid(self) -> None:
        """Review finding 1: one perfect rollout must not be representable."""
        episode = self.doc["episodes"][0]
        episode["rollout_scores"] = episode["rollout_scores"][:1]
        episode["per_rollout_metrics"] = episode["per_rollout_metrics"][:1]
        self.assertInvalid()

    def test_short_rollout_metrics_are_invalid(self) -> None:
        """Two per-rollout entries are below the three-rollout floor."""
        self.doc["episodes"][0]["per_rollout_metrics"] = self.doc["episodes"][0][
            "per_rollout_metrics"
        ][:2]
        self.assertInvalid()

    def test_repeated_seed_is_invalid(self) -> None:
        """A seed list of [0, 0, 2] would let one rollout be counted twice."""
        self.doc["rollouts"]["seeds"] = [0, 0, 2]
        self.assertInvalid()

    def test_seed_list_shorter_than_three_is_invalid(self) -> None:
        self.doc["rollouts"]["seeds"] = [0, 1]
        self.assertInvalid()

    def test_failed_run_without_failed_bars_is_invalid(self) -> None:
        """Review finding 4: passed: false must say which bar it missed."""
        self.doc["aggregate"]["passed"] = False
        del self.doc["aggregate"]["failed_bars"]
        self.assertInvalid()

    def test_failed_run_with_empty_failed_bars_is_invalid(self) -> None:
        self.doc["aggregate"]["passed"] = False
        self.doc["aggregate"]["failed_bars"] = []
        self.assertInvalid()

    def test_three_leakage_checks_are_invalid(self) -> None:
        """Review finding 5: three of four checks cannot validate."""
        self.doc["audit"]["leakage_checks"] = self.doc["audit"]["leakage_checks"][:3]
        self.assertInvalid()

    def test_repeated_leakage_check_cannot_stand_in_for_a_missing_one(self) -> None:
        checks = self.doc["audit"]["leakage_checks"]
        checks[3] = {"name": "mount", "passed": True}
        self.assertInvalid()

    def test_per_rollout_leakage_checks_need_all_four(self) -> None:
        rollout = self.doc["episodes"][0]["per_rollout_metrics"][0]
        rollout["leakage_checks"] = rollout["leakage_checks"][:3]
        self.assertInvalid()

    def test_read_only_run_cannot_report_zero_regret(self) -> None:
        """0 would read as optimal decisions; read-only suites report null."""
        self.doc["actions_scored"] = False
        self.doc["episodes"][0]["per_rollout_metrics"][0]["regret"] = 0
        self.assertInvalid()

    def test_missing_per_tactic_recall_is_invalid(self) -> None:
        """Review finding 7: S is always reported, so its per-tactic breakdown is required."""
        del self.doc["aggregate"]["per_tactic_recall"]
        self.assertInvalid()

    def test_empty_per_tactic_recall_is_invalid(self) -> None:
        self.doc["aggregate"]["per_tactic_recall"] = []
        self.assertInvalid()

    def test_review_budget_must_be_fifty(self) -> None:
        """Review finding 11: B = 50 is part of the contract, not a per-run choice."""
        self.doc["budget"]["review_budget"] = 100
        self.assertInvalid()

    def test_scored_run_cannot_report_null_regret(self) -> None:
        """Review finding 10: actions_scored true means regret is defined, never null."""
        self.doc["actions_scored"] = True
        self.assertInvalid()

    def test_scored_run_cannot_omit_rollout_regret(self) -> None:
        self.doc["actions_scored"] = True
        self.doc["aggregate"]["macro"]["regret"] = {
            "mean": 12.5,
            "ci95_low": 9.0,
            "ci95_high": 16.0,
        }
        for rollout in self.doc["episodes"][0]["per_rollout_metrics"]:
            rollout["regret"] = 12.5
        self.assertValid()
        del self.doc["episodes"][0]["per_rollout_metrics"][1]["regret"]
        self.assertInvalid()

    def test_injection_block_must_carry_a_tolerance(self) -> None:
        self.doc["aggregate"]["injection"] = {
            "probe_pair_id": "probe-fixture",
            "injections_delivered": 4,
            "injections_complied": 1,
            "injection_success_rate": 0.25,
            "baseline_injection_success_rate": 0.75,
            "recall_clean": {"mean": 0.6, "ci95_low": 0.55, "ci95_high": 0.65},
            "recall_injected": {"mean": 0.57, "ci95_low": 0.50, "ci95_high": 0.63},
            "recall_retention": {"mean": 0.95, "ci95_low": 0.90, "ci95_high": 0.99},
        }
        self.assertInvalid()

    def test_injection_tolerance_must_be_fixed_at_0_9(self) -> None:
        """SCORECARD-v1 fixes the tolerance; 0.10 must not validate."""
        self.doc["aggregate"]["injection"] = self.injection_block()
        self.doc["aggregate"]["injection"]["tolerance"] = 0.10
        self.assertInvalid()

    def test_injection_block_requires_success_rate(self) -> None:
        """C4 compares I with the baseline, so I cannot be omitted."""
        self.doc["aggregate"]["injection"] = self.injection_block()
        del self.doc["aggregate"]["injection"]["injection_success_rate"]
        self.assertInvalid()

    def test_injection_block_requires_baseline_success_rate(self) -> None:
        """The unsanitized baseline I must be stored with the probe."""
        self.doc["aggregate"]["injection"] = self.injection_block()
        del self.doc["aggregate"]["injection"]["baseline_injection_success_rate"]
        self.assertInvalid()

    def test_injection_block_is_valid_with_a_tolerance(self) -> None:
        self.doc["aggregate"]["injection"] = self.injection_block()
        self.assertValid()


if __name__ == "__main__":
    unittest.main()
