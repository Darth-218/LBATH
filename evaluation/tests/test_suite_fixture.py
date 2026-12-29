"""Tests for the deterministic Suite O/A fixture runner and results exporter."""
from __future__ import annotations

import csv
import io
import json
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

EVAL_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = EVAL_DIR.parent
for path in (REPO_ROOT, EVAL_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from corpus import materialize, model as corpus_model  # noqa: E402
from lbath_eval import validate_scorecard  # noqa: E402
import export_scorecard  # noqa: E402
import suite_fixture  # noqa: E402


class SuiteFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rendered = suite_fixture.build_outputs()
        cls.documents = {
            run.experiment_id: json.loads(
                cls.rendered[f"{run.experiment_id}.json"].decode("utf-8")
            )
            for run in suite_fixture.FIXTURE_RUNS
        }
        cls.scenarios = corpus_model.load_corpus()
        cls.manifest = corpus_model.build_manifest()

    def test_four_runs_cover_both_suites_and_both_splits(self) -> None:
        expected = {
            "E901-evaluator-open-dev": ("open-ended", "dev", 5),
            "E902-evaluator-alert-dev": ("alert-seeded", "dev", 5),
            "E903-evaluator-open-holdout": ("open-ended", "holdout", 3),
            "E904-evaluator-alert-holdout": ("alert-seeded", "holdout", 3),
        }
        self.assertEqual(
            {run.experiment_id for run in suite_fixture.FIXTURE_RUNS},
            set(expected),
        )
        for run in suite_fixture.FIXTURE_RUNS:
            with self.subTest(run.experiment_id):
                suite, split, episodes = expected[run.experiment_id]
                document = self.documents[run.experiment_id]
                scorecard = document["scorecard"]
                self.assertEqual(document["experiment"], run.experiment_id)
                self.assertEqual(document["status"], "fixture")
                self.assertEqual(scorecard["experiment_id"], run.experiment_id)
                self.assertEqual(scorecard["suite"], suite)
                self.assertEqual(
                    scorecard["dataset"]["holdout_split_id"],
                    corpus_model.SPLITS[split],
                )
                self.assertEqual(len(scorecard["episodes"]), episodes)
                self.assertEqual(scorecard["rollouts"]["k"], suite_fixture.K)
                self.assertEqual(
                    scorecard["rollouts"]["seeds"], list(suite_fixture.SEEDS)
                )
                self.assertFalse(scorecard["actions_scored"])
                validate_scorecard(scorecard)
                self.assertTrue(
                    all(
                        check["passed"]
                        for check in scorecard["audit"]["leakage_checks"]
                    )
                )

    def test_committed_results_are_current(self) -> None:
        problems = export_scorecard.check_outputs(
            self.rendered, REPO_ROOT / "results"
        )
        self.assertEqual(problems, [])
        self.assertEqual(len(self.rendered), 16)

    def test_csv_has_one_row_per_episode_rollout(self) -> None:
        for run in suite_fixture.FIXTURE_RUNS:
            with self.subTest(run.experiment_id):
                text = self.rendered[f"{run.experiment_id}.csv"].decode("utf-8")
                rows = list(csv.DictReader(io.StringIO(text)))
                scorecard = self.documents[run.experiment_id]["scorecard"]
                self.assertEqual(
                    len(rows),
                    len(scorecard["episodes"]) * scorecard["rollouts"]["k"],
                )
                self.assertEqual(list(rows[0]), export_scorecard.CSV_FIELDS)
                self.assertEqual(
                    {row["experiment"] for row in rows}, {run.experiment_id}
                )
                self.assertEqual(
                    {row["suite"] for row in rows}, {scorecard["suite"]}
                )

    def test_fixture_is_explicitly_not_a_model_run(self) -> None:
        for run in suite_fixture.FIXTURE_RUNS:
            scorecard = self.documents[run.experiment_id]["scorecard"]
            self.assertEqual(scorecard["hunter"]["model"]["provider"], "fixture")
            for episode in scorecard["episodes"]:
                for metrics in episode["per_rollout_metrics"]:
                    self.assertEqual(metrics["cost"]["usd"], 0.0)
                    self.assertEqual(metrics["cost"]["tokens_in"], 0)
                    self.assertEqual(metrics["cost"]["tokens_out"], 0)
            markdown = self.rendered[f"{run.experiment_id}.md"].decode("utf-8")
            self.assertIn("Fixture only — not a paper measurement.", markdown)
            self.assertIn("fixture only; not a paper result", markdown)

    def test_bundles_are_ground_truth_free_and_seed_safe(self) -> None:
        forbidden = {
            "malicious_event_ids",
            "steps",
            "scenario_id",
            "scorecard",
            "per_rollout_metrics",
        }
        for run in suite_fixture.FIXTURE_RUNS:
            with self.subTest(run.experiment_id):
                bundle, truths = suite_fixture.build_bundle_document(
                    run, self.scenarios, self.manifest
                )
                keys = corpus_model.seed_keys(bundle)
                self.assertFalse(forbidden & keys)
                text = json.dumps(bundle).lower()
                for scenario in self.scenarios:
                    self.assertNotIn(scenario["scenario_id"].lower(), text)
                    seed, _ = materialize.materialize(scenario)
                    self.assertEqual(
                        corpus_model.seed_label_leaks(seed, scenario), []
                    )
                self.assertEqual(
                    {episode["episode_id"] for episode in bundle["episodes"]},
                    set(truths),
                )
                self.assertIn(
                    "outside the hunter workspace",
                    bundle["leakage"]["mount"]["detail"],
                )

    def test_svg_is_valid_xml_and_marks_fixture_status(self) -> None:
        for run in suite_fixture.FIXTURE_RUNS:
            with self.subTest(run.experiment_id):
                relative = f"figures/{run.experiment_id}-per-tactic.svg"
                text = self.rendered[relative].decode("utf-8")
                root = ET.fromstring(text)
                self.assertTrue(root.tag.endswith("svg"))
                self.assertIn("fixture only, not a paper measurement", text)
                scorecard = self.documents[run.experiment_id]["scorecard"]
                for row in scorecard["aggregate"]["per_tactic_recall"]:
                    self.assertIn(row["tactic"], text)

    def test_check_detects_missing_and_stale_generated_files(self) -> None:
        subset = {
            key: self.rendered[key]
            for key in sorted(self.rendered)[:4]
        }
        with tempfile.TemporaryDirectory() as temp:
            results_dir = Path(temp)
            export_scorecard.write_outputs(subset, results_dir)
            self.assertEqual(
                export_scorecard.check_outputs(subset, results_dir), []
            )
            keys = sorted(subset)
            first, second = keys[0], keys[1]
            (results_dir / first).unlink()
            self.assertTrue(
                any(
                    "missing" in problem
                    for problem in export_scorecard.check_outputs(subset, results_dir)
                )
            )
            (results_dir / second).write_text("tampered\n", encoding="utf-8")
            self.assertTrue(
                any(
                    "stale" in problem
                    for problem in export_scorecard.check_outputs(subset, results_dir)
                )
            )


if __name__ == "__main__":
    unittest.main()
