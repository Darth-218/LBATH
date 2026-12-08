"""End-to-end: bundle + hidden ground truth -> validated SCORECARD-v1."""
from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from lbath_eval import (
    BundleError,
    build_scorecard,
    load_bundle,
    load_ground_truth,
    validate_scorecard,
)
from lbath_eval.aggregate import Interval, failed_bars

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
BUNDLE = FIXTURES / "mini_bundle.json"
GT_DIR = FIXTURES / "gt"


def load_fixture_document() -> dict:
    return json.loads(BUNDLE.read_text(encoding="utf-8"))


def score(document: dict, gt_dir: Path = GT_DIR):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "bundle.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        bundle = load_bundle(path)
        gt = load_ground_truth(gt_dir, bundle)
        return build_scorecard(bundle, gt, generated_at="2026-12-02T00:00:00Z")


class PipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.scorecard = score(load_fixture_document())

    def test_output_validates_against_frozen_schema(self) -> None:
        validate_scorecard(self.scorecard)
        self.assertEqual(self.scorecard["contract_version"], "SCORECARD-v1")

    def test_read_only_run_reports_null_regret(self) -> None:
        self.assertIsNone(self.scorecard["aggregate"]["macro"]["regret"])
        for episode in self.scorecard["episodes"]:
            for rollout in episode["per_rollout_metrics"]:
                self.assertIsNone(rollout["regret"])

    def test_episode_rollout_means(self) -> None:
        first = self.scorecard["episodes"][0]
        graded = [row["recall_graded"] for row in first["rollout_scores"]]
        self.assertEqual(graded, [1.0, 0.5, 0.125])
        strict = [row["recall_strict"] for row in first["rollout_scores"]]
        self.assertEqual(strict, [1.0, 0.0, 0.0])
        coverage = [row["attack_step_coverage"] for row in first["rollout_scores"]]
        self.assertEqual(coverage, [1.0, 1.0, 0.5])

    def test_macro_averages_over_episodes_not_events(self) -> None:
        macro = self.scorecard["aggregate"]["macro"]
        self.assertAlmostEqual(macro["recall_graded"]["mean"], (1.625 / 3 + 0.5) / 2, places=9)
        self.assertAlmostEqual(macro["recall_strict"]["mean"], (1.0 / 3 + 0.5) / 2, places=9)
        self.assertAlmostEqual(macro["attack_step_coverage"]["mean"], (2.5 / 3 + 0.5) / 2, places=9)
        self.assertAlmostEqual(macro["cost_usd"]["mean"], 0.075, places=9)

    def test_per_tactic_recall_is_graded_recall(self) -> None:
        rows = {row["tactic"]: row for row in self.scorecard["aggregate"]["per_tactic_recall"]}
        self.assertAlmostEqual(rows["Initial Access"]["recall"], 1.5 / 3, places=9)
        self.assertAlmostEqual(rows["Credential Access"]["recall"], 1.75 / 3, places=9)
        self.assertEqual(rows["Initial Access"]["steps_total"], 3)
        self.assertEqual(rows["Initial Access"]["steps_covered"], 2)
        self.assertAlmostEqual(rows["Persistence"]["recall"], 0.0)

    def test_failed_bars_name_what_failed(self) -> None:
        aggregate = self.scorecard["aggregate"]
        self.assertFalse(aggregate["passed"])
        self.assertEqual(len(aggregate["failed_bars"]), 3)
        text = " | ".join(aggregate["failed_bars"])
        self.assertIn("overall graded recall", text)
        self.assertIn("evidence quality", text)
        self.assertIn("Persistence", text)

    def test_all_four_leakage_checks_are_recorded(self) -> None:
        checks = self.scorecard["audit"]["leakage_checks"]
        self.assertEqual(
            [check["name"] for check in checks],
            ["mount", "trace-grep", "tool-schema", "split-isolation"],
        )
        self.assertTrue(all(check["passed"] for check in checks))

    def test_scoring_is_deterministic(self) -> None:
        again = score(load_fixture_document())
        self.assertEqual(again, self.scorecard)


class LeakageTests(unittest.TestCase):
    def test_ground_truth_identifier_in_a_query_invalidates_the_run(self) -> None:
        document = load_fixture_document()
        document["episodes"][0]["rollouts"][0]["retrieval"]["trace"].append(
            {"query": "check m1 and s2 directly", "result_ids": []}
        )
        scorecard = score(document)
        grep = next(
            check for check in scorecard["audit"]["leakage_checks"]
            if check["name"] == "trace-grep"
        )
        self.assertFalse(grep["passed"])
        self.assertFalse(scorecard["aggregate"]["passed"])

    def test_identifier_inside_a_longer_token_does_not_fire(self) -> None:
        document = load_fixture_document()
        document["episodes"][0]["rollouts"][0]["retrieval"]["trace"].append(
            {"query": "search m10 and s20", "result_ids": []}
        )
        scorecard = score(document)
        grep = next(
            check for check in scorecard["audit"]["leakage_checks"]
            if check["name"] == "trace-grep"
        )
        self.assertTrue(grep["passed"])


class ScoredActionTests(unittest.TestCase):
    def test_regret_uses_the_published_cost_matrix(self) -> None:
        document = load_fixture_document()
        document["actions_scored"] = True
        document["cost_matrix"] = {
            "c_false_negative": 10,
            "c_false_positive": 1,
            "c_action": 0.5,
        }
        for episode in document["episodes"]:
            for rollout in episode["rollouts"]:
                rollout["actions"] = [{"action_id": "a1", "target_event_id": "m1"}]

        scorecard = score(document)
        self.assertTrue(scorecard["actions_scored"])
        macro_regret = scorecard["aggregate"]["macro"]["regret"]
        self.assertIsNotNone(macro_regret)

        # e-01 seed 11: 0 missed + 0 benign + 0.5 action = 0.5
        # e-01 seeds 12/13: 2 missed (20) + 0 benign + 0.5 action = 20.5
        # e-02 (all seeds): 1 missed (10) + 1 benign action (1) + 0.5 = 11.5
        expected = ((0.5 + 20.5 + 20.5) / 3 + 11.5) / 2
        self.assertAlmostEqual(macro_regret["mean"], expected, places=9)


class BundleIntegrityTests(unittest.TestCase):
    def test_unknown_record_reference_is_rejected(self) -> None:
        document = load_fixture_document()
        document["episodes"][0]["rollouts"][0]["flags"][0]["record_id"] = "missing"
        with self.assertRaises(BundleError):
            score(document)

    def test_actions_without_actions_scored_are_rejected(self) -> None:
        # Silently dropping them leaves regret `null` on a rollout that did act.
        document = load_fixture_document()
        self.assertFalse(document["actions_scored"])
        document["episodes"][0]["rollouts"][0]["actions"] = [
            {"action_id": "a1", "target_event_id": "m1"}
        ]
        with self.assertRaises(BundleError):
            score(document)

    def test_action_on_an_unresolvable_event_is_rejected(self) -> None:
        # Unresolved targets were counted as benign, i.e. the run got credited
        # for recognizing an event that is not even in the evidence snapshot.
        document = load_fixture_document()
        document["actions_scored"] = True
        document["cost_matrix"] = {
            "c_false_negative": 10,
            "c_false_positive": 1,
            "c_action": 0.5,
        }
        for episode in document["episodes"]:
            for rollout in episode["rollouts"]:
                rollout["actions"] = [{"action_id": "a1", "target_event_id": "ghost"}]
        with self.assertRaises(BundleError):
            score(document)

    def test_seed_count_must_match_k(self) -> None:
        document = load_fixture_document()
        document["rollouts"]["seeds"] = [11, 12]
        with self.assertRaises(BundleError):
            score(document)

    def test_missing_ground_truth_is_rejected(self) -> None:
        document = load_fixture_document()
        document["episodes"].append(copy.deepcopy(document["episodes"][0]))
        document["episodes"][-1]["episode_id"] = "e-03"
        with self.assertRaises(BundleError):
            score(document)

    def test_single_rollout_is_not_scorable(self) -> None:
        document = load_fixture_document()
        document["rollouts"] = {"k": 1, "seeds": [11], "bootstrap_seed": 1}
        with self.assertRaises(BundleError):
            score(document)


class SingleEpisodeTests(unittest.TestCase):
    def test_a_degenerate_interval_cannot_clear_a_bar(self) -> None:
        passing = {
            "recall_graded": Interval(0.90, 0.90, 0.90),
            "evidence_quality": Interval(0.95, 0.95, 0.95),
        }
        _, failures, _ = failed_bars(passing, [], {}, episode_count=1)
        self.assertTrue(failures)
        self.assertIn("fewer than two episodes", " | ".join(failures))

    def test_one_episode_run_cannot_report_passed(self) -> None:
        document = load_fixture_document()
        document["episodes"] = [document["episodes"][0]]
        document["episodes"][0]["episode_id"] = "e-01"
        with tempfile.TemporaryDirectory() as tmp:
            gt_dir = Path(tmp)
            (gt_dir / "e-01.json").write_bytes((GT_DIR / "e-01.json").read_bytes())
            scorecard = score(document, gt_dir)
        self.assertEqual(scorecard["aggregate"]["episode_count"], 1)
        self.assertFalse(scorecard["aggregate"]["passed"])
        self.assertIn(
            "fewer than two episodes", " | ".join(scorecard["aggregate"]["failed_bars"])
        )


if __name__ == "__main__":
    unittest.main()
