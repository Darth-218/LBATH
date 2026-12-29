"""End-to-end: bundle + hidden ground truth -> validated SCORECARD-v1."""
from __future__ import annotations

import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from lbath_eval import (
    BundleError,
    build_scorecard,
    load_bundle,
    load_ground_truth,
    validate_scorecard,
)
import lbath_eval.__main__ as main_module
from lbath_eval.__main__ import main
from lbath_eval.aggregate import Interval, failed_bars, tactic_table
from lbath_eval.metrics import TacticOutcome
from lbath_eval.scorecard import ScorecardError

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

    def test_per_tactic_recall_is_step_recall(self) -> None:
        # SCORECARD-v1 (paper/method.md section 3.2): per-tactic recall is
        # steps_covered / steps_total, not graded event recall.
        rows = {row["tactic"]: row for row in self.scorecard["aggregate"]["per_tactic_recall"]}
        self.assertEqual(rows["Initial Access"]["steps_total"], 3)
        self.assertEqual(rows["Initial Access"]["steps_covered"], 2)
        self.assertAlmostEqual(rows["Initial Access"]["recall"], 2 / 3, places=9)
        self.assertAlmostEqual(rows["Credential Access"]["recall"], 1.0, places=9)
        self.assertAlmostEqual(rows["Execution"]["recall"], 1.0, places=9)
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


class DiagnosticsTests(unittest.TestCase):
    def _rollout_diagnostics(self, document: dict, episode_index: int, seed: int) -> dict:
        scorecard = score(document)
        rollout = next(
            row
            for row in scorecard["episodes"][episode_index]["per_rollout_metrics"]
            if row["seed"] == seed
        )
        return rollout["diagnostics"]

    def test_duplicate_flags_do_not_change_diagnostics(self) -> None:
        # Finding N15: credit collapses repeated flags, so diagnostics must use
        # the same distinct list instead of the raw flags.
        document = load_fixture_document()
        baseline = self._rollout_diagnostics(document, 0, 11)
        first = document["episodes"][0]["rollouts"][0]["flags"][0]
        document["episodes"][0]["rollouts"][0]["flags"] = [
            copy.deepcopy(first) for _ in range(6)
        ] + document["episodes"][0]["rollouts"][0]["flags"][1:]

        repeated = self._rollout_diagnostics(document, 0, 11)

        self.assertEqual(baseline["precision"], 1.0)
        self.assertEqual(baseline["flags_per_episode"], 2)
        self.assertEqual(repeated, baseline)

    def test_duplicates_do_not_consume_review_budget(self) -> None:
        # Finding N15: 55 copies of a high-confidence benign flag used to fill
        # the B = 50 review budget and push a lower-confidence true flag out.
        document = load_fixture_document()
        rollout = document["episodes"][0]["rollouts"][0]
        benign = {"record_id": "r4", "tactic": None, "confidence": 0.9}
        true_flag = {"record_id": "r1", "tactic": "Initial Access", "confidence": 0.5}
        rollout["flags"] = [dict(benign) for _ in range(55)] + [true_flag]

        diagnostics = self._rollout_diagnostics(document, 0, 11)

        self.assertEqual(diagnostics["flags_per_episode"], 2)
        self.assertEqual(diagnostics["precision"], 0.5)
        self.assertEqual(diagnostics["precision_at_budget"], 0.5)


class LeakageTests(unittest.TestCase):
    def test_ground_truth_identifier_in_a_query_invalidates_the_run(self) -> None:
        document = load_fixture_document()
        document["episodes"][0]["rollouts"][0]["retrieval"]["trace"].append(
            {"query": "check m1 and s2 directly", "result_ids": []}
        )
        document["episodes"][0]["rollouts"][0]["retrieval"]["queries"] += 1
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
        document["episodes"][0]["rollouts"][0]["retrieval"]["queries"] += 1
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

    def test_null_metadata_record_cannot_hide_an_event(self) -> None:
        # A raw record with no host/time inserted before the normal one used to
        # win `setdefault`, dropping e-01 seed 12 from 0.50 to 0.25.
        document = load_fixture_document()
        document["evidence"].insert(
            0,
            {
                "record_id": "r-raw",
                "event_id": "m1",
                "host": None,
                "timestamp": None,
                "sha256": "4" * 64,
            },
        )
        scorecard = score(document)
        graded = [row["recall_graded"] for row in scorecard["episodes"][0]["rollout_scores"]]
        self.assertEqual(graded, [1.0, 0.5, 0.125])

    def test_conflicting_metadata_for_one_event_is_rejected(self) -> None:
        document = load_fixture_document()
        document["evidence"].append(
            {
                "record_id": "r-other-host",
                "event_id": "m1",
                "host": "h9",
                "timestamp": "2026-06-01T10:00:00Z",
                "sha256": "5" * 64,
            }
        )
        with self.assertRaises(BundleError):
            score(document)

    def test_retrieval_queries_must_match_the_trace(self) -> None:
        document = load_fixture_document()
        document["episodes"][0]["rollouts"][0]["retrieval"]["queries"] = 99
        with self.assertRaises(BundleError):
            score(document)

    def test_malformed_ground_truth_is_a_bundle_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gt_dir = Path(tmp)
            for name in ("e-01.json", "e-02.json"):
                (gt_dir / name).write_bytes((GT_DIR / name).read_bytes())
            (gt_dir / "e-01.json").write_text("{not json", encoding="utf-8")
            with self.assertRaises(BundleError):
                score(load_fixture_document(), gt_dir)

    def test_cli_reports_malformed_ground_truth_without_a_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gt_dir = Path(tmp)
            for name in ("e-01.json", "e-02.json"):
                (gt_dir / name).write_bytes((GT_DIR / name).read_bytes())
            (gt_dir / "e-02.json").write_text("{not json", encoding="utf-8")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = main([str(BUNDLE), "--ground-truth", str(gt_dir)])
        self.assertEqual(code, 1)
        self.assertIn("error:", stderr.getvalue())

    def test_cli_reports_a_scorecard_error_without_a_traceback(self) -> None:
        stderr = io.StringIO()
        with mock.patch.object(main_module, "build_scorecard", side_effect=ScorecardError("boom")):
            with contextlib.redirect_stderr(stderr):
                code = main([str(BUNDLE), "--ground-truth", str(GT_DIR)])
        self.assertEqual(code, 1)
        self.assertIn("boom", stderr.getvalue())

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


class TacticTableTests(unittest.TestCase):
    def test_per_tactic_recall_is_pooled_not_macro_averaged(self) -> None:
        # Episode A: one step, covered. Episode B: three steps, none covered.
        # Pooled = 1/4 = 0.25; a macro-average over episodes = 0.50.
        per_episode = {
            "e-a": {"Initial Access": TacticOutcome(steps_total=1, steps_covered=1)},
            "e-b": {"Initial Access": TacticOutcome(steps_total=3, steps_covered=0)},
        }
        rows = tactic_table(per_episode)
        self.assertAlmostEqual(rows[0]["recall"], 0.25)
        self.assertEqual(rows[0]["steps_total"], 4)
        self.assertEqual(rows[0]["steps_covered"], 1)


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
