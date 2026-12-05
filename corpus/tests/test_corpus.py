"""Tests for the TTP-sequence regression corpus (issue #13 / R-08).

Covers the acceptance criteria directly: TTP labels, cross-platform scenarios,
hold-out tenants and windows, explicit Initial Access and Credential Access
cases, provenance and license, and the dataset manifest. The last test scores a
materialized scenario with the SCORECARD-v1 evaluator (#12), which is what makes
this a *regression* corpus and not just a folder of JSON.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from jsonschema import Draft202012Validator, FormatChecker

from corpus import materialize as materializer
from corpus import model

EVALUATION_DIR = PROJECT_ROOT / "evaluation"
SCORECARD_SCHEMA_PATH = PROJECT_ROOT / "artifacts" / "scorecard-v1" / "scorecard.schema.json"
FORBIDDEN_SEED_KEYS = {
    "tactic",
    "technique",
    "role",
    "steps",
    "step_id",
    "malicious",
    "malicious_event_ids",
    "split",
}


def _keys(value: object) -> set[str]:
    found: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            found.add(key)
            found |= _keys(item)
    elif isinstance(value, list):
        for item in value:
            found |= _keys(item)
    return found


def _overlap(left: dict, right: dict) -> bool:
    def moment(value: str):
        from datetime import datetime

        return datetime.fromisoformat(value.replace("Z", "+00:00"))

    return not (
        moment(left["end"]) <= moment(right["start"])
        or moment(right["end"]) <= moment(left["start"])
    )


def _bundle_from_seed(seed: dict, truth: dict) -> dict:
    """A synthetic hunter output over a corpus seed: exact flags + one false positive."""
    tactic_of = {
        event_id: step["tactic"]
        for step in truth["steps"]
        for event_id in step["event_ids"]
    }
    malicious = list(truth["malicious_event_ids"])
    benign = [
        item["record_id"]
        for item in seed["evidence"]
        if item["record_id"] not in set(malicious)
    ]
    flags = [
        {"record_id": event_id, "tactic": tactic_of[event_id], "confidence": 0.95}
        for event_id in malicious
    ]
    if benign:
        flags.append({"record_id": benign[0], "tactic": None, "confidence": 0.2})
    seeds = [101, 102, 103]
    rollouts = [
        {
            "seed": rollout_seed,
            "flags": flags,
            "findings": [
                {
                    "finding_id": f"f-{rollout_seed}",
                    "evidence": malicious,
                    "sufficient": True,
                }
            ],
            "cost": {
                "usd": 0.0,
                "tokens_in": 0,
                "tokens_out": 0,
                "tool_calls": 2,
                "agent_turns": 1,
                "wall_clock_s": 5.0,
            },
            "retrieval": {
                "queries": 1,
                "trace": [
                    {
                        "query": "corpus regression lookup over the evidence seed",
                        "result_ids": malicious,
                    }
                ],
            },
            "first_hit_latency_s": 4.0,
        }
        for rollout_seed in seeds
    ]
    return {
        "bundle_version": 1,
        "experiment_id": "E901-corpus-fixture",
        "suite": seed["suite"][0],
        "actions_scored": False,
        "dataset": seed["dataset"],
        "hunter": {
            "name": "corpus-fixture-hunter",
            "config_sha256": "c" * 64,
            "model": {"provider": "fixture", "name": "fixture-model", "version": "0.0"},
            "temperature": 0,
        },
        "rollouts": {"k": 3, "seeds": seeds, "bootstrap_seed": 20261205},
        "budget": {"max_tool_calls": 200, "review_budget": 50},
        "evidence": seed["evidence"],
        "episodes": [{"episode_id": seed["episode_id"], "rollouts": rollouts}],
        "leakage": {
            "mount": {"passed": True, "detail": "hidden ground truth not mounted"},
            "tool-schema": {"passed": True, "detail": "no tool exposes labels"},
            "split-isolation": {
                "passed": True,
                "detail": "holdout tenants and windows disjoint from dev",
            },
        },
    }


class CorpusTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.scenarios = model.load_corpus()
        cls.by_id = {scenario["scenario_id"]: scenario for scenario in cls.scenarios}
        cls.manifest = model.build_manifest()

    def test_manifest_and_report_are_current(self) -> None:
        self.assertEqual(model.check(), [])

    def test_manifest_digest_is_the_manifest_without_itself(self) -> None:
        self.assertEqual(
            self.manifest["manifest_sha256"], model.manifest_digest(self.manifest)
        )
        self.assertEqual(len(self.manifest["manifest_sha256"]), 64)

    def test_every_scenario_records_provenance_and_license(self) -> None:
        for scenario in self.scenarios:
            provenance = scenario["provenance"]
            self.assertEqual(provenance["kind"], "synthetic")
            self.assertFalse(provenance["contains_real_telemetry"])
            self.assertEqual(provenance["license"], "CC-BY-4.0")
            self.assertTrue(provenance["references"])
            self.assertTrue(provenance["method"].strip())
            self.assertFalse(
                materializer.materialize(scenario, self.manifest)[0].get("split"),
                f"{scenario['scenario_id']}: the seed must not carry a split label",
            )

    def test_initial_and_credential_access_appear_in_both_splits(self) -> None:
        for split in ("dev", "holdout"):
            tactics = {
                step["tactic"]
                for scenario in self.scenarios
                if scenario["split"] == split
                for step in scenario["steps"]
            }
            for required in ("Initial Access", "Credential Access"):
                self.assertIn(
                    required,
                    tactics,
                    f"{split}: no {required} step; the paper's tactic-coverage "
                    "analysis needs both",
                )

    def test_every_platform_family_is_covered(self) -> None:
        platforms = {
            event["platform"] for scenario in self.scenarios for event in scenario["events"]
        }
        self.assertEqual(platforms, {"windows", "linux", "cloud", "network"})
        multi = [
            scenario
            for scenario in self.scenarios
            if len(scenario["platforms"]) > 1
        ]
        self.assertTrue(multi, "at least one scenario must span two platforms")

    def test_holdout_tenants_and_windows_are_disjoint_from_dev(self) -> None:
        dev = [s for s in self.scenarios if s["split"] == "dev"]
        holdout = [s for s in self.scenarios if s["split"] == "holdout"]
        self.assertTrue(dev and holdout)
        dev_tenants = {s["tenant"]["id"] for s in dev}
        holdout_tenants = {s["tenant"]["id"] for s in holdout}
        self.assertFalse(dev_tenants & holdout_tenants)
        for left in dev:
            for right in holdout:
                self.assertFalse(
                    _overlap(left["time_window"], right["time_window"]),
                    f"{left['scenario_id']} overlaps {right['scenario_id']}",
                )

    def test_ground_truth_steps_are_disjoint_and_complete(self) -> None:
        for scenario in self.scenarios:
            truth = model.ground_truth(scenario)
            owned: set[str] = set()
            for step in truth["steps"]:
                self.assertFalse(owned & set(step["event_ids"]))
                owned |= set(step["event_ids"])
            self.assertEqual(owned, set(truth["malicious_event_ids"]))

    def test_seed_carries_no_labels(self) -> None:
        for scenario in self.scenarios:
            seed, truth = materializer.materialize(scenario, self.manifest)
            forbidden = FORBIDDEN_SEED_KEYS & _keys(seed)
            self.assertFalse(
                forbidden, f"{scenario['scenario_id']}: seed exposes {sorted(forbidden)}"
            )
            self.assertNotIn(
                "split", seed["dataset"],
                "the split id is named explicitly, never as a bare classification",
            )
            self.assertTrue(truth["malicious_event_ids"])

    def test_corpus_scores_with_the_evaluator(self) -> None:
        scenario = self.by_id["S-01-windows-phishing-to-lsass"]
        seed, truth = materializer.materialize(scenario, self.manifest)
        with tempfile.TemporaryDirectory() as raw:
            work = Path(raw)
            hidden = work / "hidden"
            hidden.mkdir()
            (work / "bundle.json").write_text(
                json.dumps(_bundle_from_seed(seed, truth)), encoding="utf-8"
            )
            (hidden / f"{seed['episode_id']}.json").write_text(
                json.dumps(truth), encoding="utf-8"
            )
            out = work / "scorecard.json"
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "lbath_eval",
                    str(work / "bundle.json"),
                    "--ground-truth",
                    str(hidden),
                    "--out",
                    str(out),
                ],
                cwd=EVALUATION_DIR,
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            scorecard = json.loads(out.read_text(encoding="utf-8"))

        schema = json.loads(SCORECARD_SCHEMA_PATH.read_text(encoding="utf-8"))
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(scorecard)
        self.assertEqual(scorecard["dataset"]["manifest_sha256"], self.manifest["manifest_sha256"])
        self.assertAlmostEqual(
            scorecard["aggregate"]["macro"]["recall_graded"]["mean"], 1.0
        )
        self.assertTrue(
            all(check["passed"] for check in scorecard["audit"]["leakage_checks"])
        )


if __name__ == "__main__":
    unittest.main()
