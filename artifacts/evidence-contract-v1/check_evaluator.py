"""Integration check using PR #40's public bundle loader and its synthetic fixture."""

import json
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from lbath_eval import load_bundle
from lbath_eval.contract import EVALUATION_DIR

from evidence_export import LAYERS, evaluator_event_id, export_evidence


class EvaluatorExportTest(unittest.TestCase):
    def test_colliding_native_ids_and_retry_load_as_two_events(self):
        example = json.loads(Path(__file__).with_name("example.json").read_text(encoding="utf-8"))
        snapshot = example["snapshot"]
        auth, network = snapshot["events"]
        self.assertEqual(auth["event_id"], network["event_id"])
        snapshot["events"].append(deepcopy(auth))
        grant = example["read_grants"]["analyst_a"]
        rows = export_evidence(snapshot, grant, grant["context"])

        fixture = EVALUATION_DIR / "tests/fixtures/mini_bundle.json"
        document = json.loads(fixture.read_text(encoding="utf-8"))
        original_events = {row["event_id"] for row in document["evidence"]}
        document["evidence"].extend(rows)
        handles = [event["normalized"]["record_id"] for event in (auth, network)]
        findings = document["episodes"][0]["rollouts"][0]["findings"]
        findings.append({"finding_id": "f-two-sources", "evidence": handles, "sufficient": True})
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "run-bundle.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            bundle = load_bundle(path)

        self.assertEqual(len(rows), 6)
        self.assertEqual(len(set(bundle.evidence.by_event) - original_events), 2)
        for event in (auth, network):
            key = evaluator_event_id(snapshot["org_id"], snapshot["incident_id"],
                                     event["source_index"], event["event_id"])
            for layer in LAYERS:
                handle = event[layer]["record_id"]
                self.assertEqual(bundle.evidence.records[handle].event_id, key)
        self.assertEqual(list(bundle.episodes[0].rollouts[0].findings[-1].evidence), handles)


if __name__ == "__main__":
    unittest.main()
