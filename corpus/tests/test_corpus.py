"""Tests for the TTP-sequence regression corpus (issue #13 / R-08).

Covers the acceptance criteria directly: TTP labels, cross-platform scenarios,
hold-out tenants and windows, explicit Initial Access and Credential Access
cases, provenance and license, and the dataset manifest. The last test scores a
materialized scenario with the SCORECARD-v1 evaluator (#12), which is what makes
this a *regression* corpus and not just a folder of JSON.
"""
from __future__ import annotations

import copy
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
    return model.seed_keys(value)


def _values(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [found for item in value.values() for found in _values(item)]
    if isinstance(value, list):
        return [found for item in value for found in _values(item)]
    return []


def _overlap(left: dict, right: dict) -> bool:
    def moment(value: str):
        from datetime import datetime

        return datetime.fromisoformat(value.replace("Z", "+00:00"))

    return not (
        moment(left["end"]) <= moment(right["start"])
        or moment(right["end"]) <= moment(left["start"])
    )


def _attestations(seed: dict, scenarios: list[dict]) -> list[dict]:
    """Leakage attestations for a run bundle, computed wherever possible.

    `tool-schema` and `split-isolation` are computed from the seed and the
    corpus. `mount` cannot be computed from either -- it is a harness fact about
    what was mounted into the hunter's workspace -- so it is supplied here and
    labelled as fixture data rather than dressed up as a check.
    """
    return [
        {
            "name": "mount",
            "passed": True,
            "detail": "fixture: this test never mounts hidden ground truth anywhere",
        },
        model.tool_schema_attestation(seed),
        model.split_isolation_attestation(scenarios),
    ]


def _bundle_from_seed(
    seed: dict, truth: dict, dataset: dict, scenarios: list[dict]
) -> dict:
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
        "dataset": dataset,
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
            check["name"]: {"passed": check["passed"], "detail": check["detail"]}
            for check in _attestations(seed, scenarios)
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
                materializer.materialize(scenario)[0].get("split"),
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
            seed, truth = materializer.materialize(scenario)
            forbidden = FORBIDDEN_SEED_KEYS & model.seed_keys(seed)
            self.assertFalse(
                forbidden, f"{scenario['scenario_id']}: seed exposes {sorted(forbidden)}"
            )
            self.assertTrue(truth["malicious_event_ids"])

    def test_seed_carries_no_label_values(self) -> None:
        # Finding B1: the key-only test cannot see a descriptive id or a split id
        # sitting in a value.
        for scenario in self.scenarios:
            seed, _ = materializer.materialize(scenario)
            self.assertEqual(
                model.seed_label_leaks(seed, scenario),
                [],
                f"{scenario['scenario_id']}: a label appears in a seed value",
            )

    def test_record_ids_are_opaque_and_role_free(self) -> None:
        # Finding B1: scenario event ids (m1/c1/b1) encode the role. Neither the
        # seed nor the hidden ground truth may carry them, and changing a role
        # must not change a record id.
        for scenario in self.scenarios:
            seed, truth = materializer.materialize(scenario)
            ids = [item["record_id"] for item in seed["evidence"]]
            self.assertEqual(len(ids), len(set(ids)))
            for item in seed["evidence"]:
                self.assertRegex(item["record_id"], r"^rec-[0-9a-f]{16}$")
                self.assertEqual(item["event_id"], item["record_id"])
            hidden_ids = set(truth["malicious_event_ids"])
            for step in truth["steps"]:
                hidden_ids |= set(step["event_ids"])
                hidden_ids |= set(step.get("context_event_ids") or [])
            self.assertTrue(hidden_ids <= set(ids))
            original = {
                event["event_id"]: model.record_id(event)
                for event in scenario["events"]
            }
            flipped = copy.deepcopy(scenario)
            for event in flipped["events"]:
                event["role"] = (
                    "benign" if event["role"] != "benign" else "malicious"
                )
            for event in flipped["events"]:
                self.assertEqual(
                    model.record_id(event), original[event["event_id"]]
                )

    def test_episode_ids_are_opaque(self) -> None:
        for scenario in self.scenarios:
            seed, truth = materializer.materialize(scenario)
            self.assertRegex(seed["episode_id"], r"^ep-[0-9a-f]{16}$")
            self.assertNotIn(scenario["scenario_id"], seed["episode_id"])
            self.assertEqual(truth["episode_id"], seed["episode_id"])

    def test_seed_has_no_dataset_or_scenario_pointer(self) -> None:
        # Finding B1/B2: a manifest digest resolves to this scenario's tactics and
        # split, and the scenario id names the tactic path. Neither is seed-side.
        split_ids = set(model.SPLITS.values())
        for scenario in self.scenarios:
            seed, _ = materializer.materialize(scenario)
            self.assertNotIn("dataset", seed)
            self.assertNotIn("scenario_id", seed)
            values = [
                value.lower()
                for value in _values(seed)
            ]
            self.assertFalse(
                [value for value in values if any(s.lower() in value for s in split_ids)],
                f"{scenario['scenario_id']}: the seed names a split",
            )

    def test_the_harness_adds_the_dataset_ref_and_split(self) -> None:
        for scenario in self.scenarios:
            dataset = model.bundle_dataset(scenario, self.manifest)
            self.assertEqual(dataset["holdout_split_id"], model.SPLITS[scenario["split"]])
            self.assertEqual(dataset["manifest_sha256"], self.manifest["manifest_sha256"])
            self.assertNotIn("holdout_split_id", materializer.materialize(scenario)[0])

    def test_leakage_attestations_are_computed_not_asserted(self) -> None:
        # Finding B3: poisoning the seed must move the attestation.
        seed, _ = materializer.materialize(self.by_id["S-01-windows-phishing-to-lsass"])
        clean = {check["name"]: check for check in _attestations(seed, self.scenarios)}
        self.assertTrue(all(check["passed"] for check in clean.values()))

        poisoned = copy.deepcopy(seed)
        poisoned["evidence"][0]["tactic"] = "Initial Access"
        poisoned["scenario_id"] = "S-01-windows-phishing-to-lsass"
        dirty = {check["name"]: check for check in _attestations(poisoned, self.scenarios)}

        self.assertFalse(dirty["tool-schema"]["passed"], dirty["tool-schema"]["detail"])

    def test_split_isolation_is_computed_from_the_corpus(self) -> None:
        blended = copy.deepcopy(self.scenarios)
        dev_tenant = next(s for s in blended if s["split"] == "dev")["tenant"]["id"]
        next(s for s in blended if s["split"] == "holdout")["tenant"]["id"] = dev_tenant

        result = model.split_isolation_attestation(blended)

        self.assertFalse(result["passed"], result["detail"])

    def test_seed_evidence_can_support_a_hunt(self) -> None:
        # Finding N1: without a summary/source/platform the seed is not evidence.
        for scenario in self.scenarios:
            seed, _ = materializer.materialize(scenario)
            for item in seed["evidence"]:
                for field in ("summary", "source", "platform", "host", "timestamp"):
                    self.assertIn(field, item)
                    self.assertTrue(item[field])

    def test_structural_checks_catch_drift_the_manifest_would_miss(self) -> None:
        scenario = self.by_id["S-01-windows-phishing-to-lsass"]

        def problems(mutate) -> str:
            broken = copy.deepcopy(scenario)
            mutate(broken)
            return "\n".join(model.check_scenarios([broken]))

        def duplicate_step_id(broken: dict) -> None:
            broken["steps"][1]["step_id"] = broken["steps"][0]["step_id"]

        def cross_family_source(broken: dict) -> None:
            broken["events"][0]["source"] = "auditd"

        def step_platform_drift(broken: dict) -> None:
            broken["steps"][0]["platform"] = "cloud"

        def shared_context(broken: dict) -> None:
            broken["steps"][1]["context_event_ids"] = list(broken["steps"][0]["context_event_ids"])

        self.assertIn("step ids must be unique", problems(duplicate_step_id))
        self.assertIn("family", problems(cross_family_source))
        self.assertIn("step but event", problems(step_platform_drift))
        self.assertIn("context event", problems(shared_context))

    def test_both_tactics_are_required_in_both_splits(self) -> None:
        scenarios = copy.deepcopy(self.scenarios)
        for scenario in scenarios:
            if scenario["split"] == "holdout":
                scenario["steps"] = [
                    step for step in scenario["steps"] if step["tactic"] != "Credential Access"
                ]

        problems = "\n".join(model.check_scenarios(scenarios))

        self.assertIn("holdout: no Credential Access step", problems)

    def test_hidden_output_must_be_git_ignored(self) -> None:
        # Finding N4: `--out corpus` used to be able to write unignored ground truth.
        self.assertIs(materializer._gitignored(model.ROOT / "hidden"), True)
        self.assertIs(materializer._gitignored(model.ROOT / "reports"), False)

    def test_corpus_scores_with_the_evaluator(self) -> None:
        scenario = self.by_id["S-01-windows-phishing-to-lsass"]
        seed, truth = materializer.materialize(scenario)
        dataset = model.bundle_dataset(scenario, self.manifest)
        with tempfile.TemporaryDirectory() as raw:
            work = Path(raw)
            hidden = work / "hidden"
            hidden.mkdir()
            (work / "bundle.json").write_text(
                json.dumps(_bundle_from_seed(seed, truth, dataset, self.scenarios)),
                encoding="utf-8",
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
