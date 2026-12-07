"""Exercise the live M2 interfaces with the unmodified freeze functions and bundle loader."""

import json
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from lbath_eval import load_bundle
from lbath_eval.contract import EVALUATION_DIR
from lbath_eval.interfaces import EvidenceStore, RetrievalTrace, freeze_evidence, freeze_retrieval

from telemetry.normalize import evidence
from telemetry.retrieval import retriever
from telemetry.store import Store
from telemetry.tests.test_foundation import CONTEXT, QUERY, RAW, SOURCES, read_grant
from telemetry.tools import ReadTools, Status


class EvaluatorHandoff(unittest.TestCase):
    def test_store_finding_and_rollout_trace_load_together(self):
        store = Store(":memory:")
        self.addCleanup(store.close)
        ids = [store.ingest(source, "evt-42", raw) for source, raw in zip(SOURCES, RAW)]
        self.assertEqual(store.ingest(SOURCES[0], "evt-42", RAW[0]), ids[0])
        reader = store.reader(CONTEXT, read_grant)
        self.assertIsInstance(reader, EvidenceStore)
        bundle = json.loads((EVALUATION_DIR / "tests/fixtures/mini_bundle.json").read_text(encoding="utf-8"))
        episode = bundle["episodes"][0]
        rollout = episode["rollouts"][0]
        tools = ReadTools(reader, "loader-hunt", episode["episode_id"], rollout["seed"])
        self.assertIsInstance(tools, RetrievalTrace)
        results = [retriever("active-query-first", tools).retrieve(replace(QUERY, code="process.start")),
                   retriever("fixed-rag", tools, [ids[-1]]).retrieve(QUERY)]
        self.assertTrue(all(r.status == Status.OK for r in results))
        handles = [r.observations[0].record_id for r in results]
        finding = store.save_finding(reader, lambda: {"context": CONTEXT, "operation": "finding.append"},
                                     "f-telemetry", "Two cited observations", handles)
        rollout["findings"].append({"finding_id": finding["finding_id"], "sufficient": True,
                                    "evidence": [c["record_id"] for c in finding["citations"]]})
        rows = freeze_evidence(reader, "inc-1")
        self.assertEqual(len(rows), 12)
        bundle["evidence"].extend(rows)
        rollout["retrieval"] = freeze_retrieval(tools, episode["episode_id"], rollout["seed"])
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "bundle.json"
            path.write_text(json.dumps(bundle), encoding="utf-8")
            loaded = load_bundle(path)
        actual = loaded.episodes[0].rollouts[0]
        self.assertEqual(actual.findings[-1].evidence, (ids[0], ids[-1]))
        self.assertEqual([q.result_ids for q in actual.retrieval.trace], [(ids[0],), (ids[-1],)])
        self.assertEqual(actual.retrieval.queries, 2)
        for source, record_id in zip(SOURCES, ids):
            key = evidence.evaluator_event_id(source.org, source.incident, source.index, "evt-42")
            self.assertIn(key, loaded.evidence.by_event)
            self.assertEqual(loaded.evidence.records[record_id].event_id, key)
            self.assertIsNotNone(loaded.evidence.by_event[key].timestamp)


if __name__ == "__main__":
    unittest.main()
