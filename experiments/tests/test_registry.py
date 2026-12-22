"""Negative and contract tests for the experiment registry validator (issue #28)."""
from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from experiments import validate_registry  # noqa: E402

SCHEMA_SOURCE = PROJECT_ROOT / "experiments" / "registry.schema.json"
DEFAULT_TRACE = "artifacts/E999-test-run/trace.jsonl"
DEFAULT_INPUT = "inputs/evidence.jsonl"


def completed_entry() -> dict:
    return {
        "id": "E999-test-run",
        "title": "Synthetic contract test",
        "issue": "#28",
        "research_question": "RQ5",
        "status": "completed",
        "description": "Synthetic entry used by validator tests.",
        "config": {"data": "synthetic", "base_seed": 1},
        "command": "python3 -m example",
        "seeds": [1],
        "model_version": None,
        "prompts": [],
        "traces": [DEFAULT_TRACE],
        "inputs": [DEFAULT_INPUT],
        "outputs": ["results/E999-test-run.json"],
        "artifacts": [DEFAULT_TRACE],
        "decision": "no-go",
    }


def planned_entry() -> dict:
    return {
        "id": "E998-planned-run",
        "title": "Planned run",
        "issue": "#28",
        "status": "planned",
        "description": "Planned entry with no provenance yet.",
        "config": None,
        "command": None,
        "inputs": [],
        "outputs": [],
        "artifacts": [],
        "decision": None,
    }


class RegistryValidatorTest(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        (self.root / "experiments").mkdir()
        (self.root / "experiments" / "registry.schema.json").write_text(
            SCHEMA_SOURCE.read_text(encoding="utf-8"), encoding="utf-8"
        )
        (self.root / "results").mkdir()
        (self.root / "reproduce" / "manifests").mkdir(parents=True)
        for relative in (DEFAULT_INPUT, DEFAULT_TRACE):
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("", encoding="utf-8")

    def write_registry(self, experiments: list[dict], create_outputs: bool = True) -> None:
        for stale in (self.root / "results").glob("*.json"):
            stale.unlink()
        if create_outputs:
            for experiment in experiments:
                if experiment.get("status") not in ("completed", "fixture"):
                    continue
                for relative in experiment.get("outputs", []):
                    if relative.startswith("results/") and relative.endswith(".json"):
                        path = self.root / relative
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_text(
                            json.dumps({"experiment": experiment["id"]}),
                            encoding="utf-8",
                        )
        registry = {"registry_version": 1, "experiments": experiments}
        (self.root / "experiments" / "registry.yaml").write_text(
            yaml.safe_dump(registry, sort_keys=False), encoding="utf-8"
        )

    def problems(self, experiments: list[dict], create_outputs: bool = True) -> list[str]:
        self.write_registry(experiments, create_outputs=create_outputs)
        return validate_registry.validate(self.root)

    def test_repository_registry_is_clean(self) -> None:
        self.assertEqual(validate_registry.validate(PROJECT_ROOT), [])

    def test_valid_completed_entry_passes(self) -> None:
        self.assertEqual(self.problems([completed_entry()]), [])

    def test_planned_entry_may_omit_provenance(self) -> None:
        self.assertEqual(self.problems([planned_entry()]), [])

    def test_duplicate_ids_are_rejected(self) -> None:
        self.assertIn(
            "duplicate experiment ids",
            self.problems([completed_entry(), completed_entry()]),
        )

    def test_completed_requires_concrete_provenance(self) -> None:
        mutations = {
            "config null": lambda e: e.__setitem__("config", None),
            "config empty": lambda e: e.__setitem__("config", {}),
            "command null": lambda e: e.__setitem__("command", None),
            "command empty": lambda e: e.__setitem__("command", ""),
            "seeds empty": lambda e: e.__setitem__("seeds", []),
            "decision null": lambda e: e.__setitem__("decision", None),
            "outputs empty": lambda e: e.__setitem__("outputs", []),
            "artifacts empty": lambda e: e.__setitem__("artifacts", []),
            "missing model_version": lambda e: e.pop("model_version"),
            "missing prompts": lambda e: e.pop("prompts"),
            "missing traces": lambda e: e.pop("traces"),
            "missing seeds": lambda e: e.pop("seeds"),
        }
        for label, mutate in mutations.items():
            with self.subTest(label):
                entry = copy.deepcopy(completed_entry())
                mutate(entry)
                self.assertTrue(self.problems([entry]), f"{label} was accepted")

    def test_completed_missing_output_path_is_rejected(self) -> None:
        problems = self.problems([completed_entry()], create_outputs=False)
        self.assertTrue(
            any("missing outputs path results/E999-test-run.json" in p for p in problems),
            problems,
        )

    def test_completed_missing_trace_path_is_rejected(self) -> None:
        entry = completed_entry()
        entry["traces"] = ["artifacts/E999-test-run/missing.jsonl"]
        problems = self.problems([entry])
        self.assertTrue(
            any("missing traces path" in p for p in problems),
            problems,
        )

    def test_completed_missing_prompt_path_is_rejected(self) -> None:
        entry = completed_entry()
        entry["prompts"] = ["prompts/missing.txt"]
        problems = self.problems([entry])
        self.assertTrue(
            any("missing prompts path" in p for p in problems),
            problems,
        )

    def test_unregistered_manifest_experiment_is_rejected(self) -> None:
        self.write_registry([planned_entry()])
        (self.root / "reproduce" / "manifests" / "bad.yaml").write_text(
            "manifest_version: 1\nexperiment_id: E997-not-registered\n",
            encoding="utf-8",
        )
        problems = validate_registry.validate(self.root)
        self.assertTrue(
            any("manifests/bad.yaml" in p and "not in the registry" in p for p in problems),
            problems,
        )

    def test_manifest_without_experiment_id_is_rejected(self) -> None:
        self.write_registry([planned_entry()])
        (self.root / "reproduce" / "manifests" / "bad.yaml").write_text(
            "manifest_version: 1\n", encoding="utf-8"
        )
        problems = validate_registry.validate(self.root)
        self.assertTrue(
            any("no 'experiment_id' field" in p for p in problems),
            problems,
        )

    def test_malformed_result_json_is_rejected(self) -> None:
        self.write_registry([completed_entry()])
        (self.root / "results" / "broken.json").write_text("{", encoding="utf-8")
        problems = validate_registry.validate(self.root)
        self.assertTrue(
            any("cannot read broken.json" in p for p in problems),
            problems,
        )

    def test_result_must_name_registered_experiment(self) -> None:
        self.write_registry([completed_entry()])
        (self.root / "results" / "other.json").write_text(
            json.dumps({"experiment": "E997-not-registered"}), encoding="utf-8"
        )
        problems = validate_registry.validate(self.root)
        self.assertTrue(
            any("results/other.json" in p and "not in the registry" in p for p in problems),
            problems,
        )


if __name__ == "__main__":
    unittest.main()
