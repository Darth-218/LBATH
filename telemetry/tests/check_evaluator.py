"""Exercise the live M2 interfaces with the unmodified freeze functions and bundle loader."""

import json
import unittest
from dataclasses import replace
from importlib import import_module
from pathlib import Path
from tempfile import TemporaryDirectory

from lbath_eval import load_bundle
from lbath_eval.contract import EVALUATION_DIR
from lbath_eval.interfaces import EvidenceStore, RetrievalTrace, freeze_evidence, freeze_retrieval

from telemetry.normalize import evidence
from telemetry.retrieval import retriever
from telemetry.store import Store
from telemetry.tests.test_foundation import CONTEXT, QUERY, RAW, SOURCES, read_grant
from telemetry.tools import HuntSession, Status, UnverifiedTraceError


class EvaluatorHandoff(unittest.TestCase):
    def test_store_finding_and_rollout_trace_load_together(self):
        store = Store(":memory:")
        self.addCleanup(store.close)
        ids = [store.ingest(source, "evt-42", raw) for source, raw in zip(SOURCES, RAW)]
        self.assertEqual(store.ingest(SOURCES[0], "evt-42", RAW[0]), ids[0])
        reader = store.reader(CONTEXT, read_grant)
        bundle = json.loads((EVALUATION_DIR / "tests/fixtures/mini_bundle.json").read_text(encoding="utf-8"))
        episode = bundle["episodes"][0]
        rollout = episode["rollouts"][0]
        session = HuntSession(reader, "loader-hunt", episode["episode_id"], rollout["seed"])
        self.assertIsInstance(session.evidence, EvidenceStore)
        self.assertIsInstance(session, RetrievalTrace)
        fixed = retriever("fixed-rag", session, [ids[-1]])
        results = [retriever("active-query-first", session).retrieve(replace(QUERY, code="process.start")),
                   fixed.retrieve(QUERY)]
        self.assertTrue(all(r.status == Status.OK for r in results))
        handles = [r.observations[0].record_id for r in results]
        reference = store.save_finding(session.evidence, lambda: {"context": CONTEXT, "operation": "finding.append"},
                                       "f-telemetry", "Two cited observations", handles)
        finding = session.evidence.resolve_finding(reference)
        rollout["findings"].append({"finding_id": finding["finding_id"], "sufficient": True,
                                    "evidence": [c["record_id"] for c in finding["citations"]]})
        late = json.loads(RAW[2]) | {"eventID": "post-run"}
        store.ingest(SOURCES[2], "post-run", json.dumps(late).encode())
        store.append_summary(SOURCES[0], "evt-42", ids[0], "Recorded after this run")
        rows = freeze_evidence(session.evidence, "inc-1")
        self.assertEqual(len(rows), 12)
        bundle["evidence"].extend(rows)
        rollout["retrieval"] = freeze_retrieval(session, episode["episode_id"], rollout["seed"])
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

    def test_redacted_attempt_cannot_be_scored_as_a_clean_trace(self):
        store = Store(":memory:")
        self.addCleanup(store.close)
        reader = store.reader(CONTEXT, read_grant)
        for mode in ("search", "active-query-first", "fixed-rag", "time-window-only"):
            with self.subTest(mode=mode):
                session = HuntSession(reader, mode, "episode", 1, max_calls=1)
                strategy = retriever("active-query-first", session)
                call = session.tools.search if mode == "search" else retriever(mode, session).retrieve
                self.assertEqual(strategy.retrieve(QUERY).status, Status.OK)
                # Even when budget exhaustion masks the validation error, the
                # restricted audit knows the arguments cannot be inspected.
                self.assertEqual(call(replace(QUERY, code="private-synthetic-term")).status, Status.BUDGET)
                audit = session.audit("episode", 1)
                self.assertEqual(audit[-1].query, "<invalid>")
                self.assertNotIn("private-synthetic-term", str(audit))
                session.finish_worker()
                reopened = HuntSession(reader, mode, "episode", 1, max_calls=1)
                with self.assertRaisesRegex(UnverifiedTraceError, "trace-grep unverified"):
                    freeze_retrieval(reopened, "episode", 1)

    def test_transient_audit_failures_cannot_export_an_empty_or_partial_trace(self):
        for operation in ("INSERT", "UPDATE"):
            with self.subTest(operation=operation):
                store = Store(":memory:")
                self.addCleanup(store.close)
                store.ingest(SOURCES[0], "evt-42", RAW[0])
                reader = store.reader(CONTEXT, read_grant)
                session = HuntSession(reader, "outage", "episode", 1)
                active = retriever("active-query-first", session)
                store.db.execute(f"""CREATE TEMP TRIGGER audit_outage BEFORE {operation} ON calls
                    BEGIN SELECT RAISE(FAIL, 'synthetic audit outage'); END""")
                failed = active.retrieve(QUERY)
                self.assertEqual((failed.status, failed.observations), (Status.UNAVAILABLE, ()))
                with self.assertRaisesRegex(ValueError, "backend_unavailable"):
                    failed.model_message()
                store.db.execute("DROP TRIGGER audit_outage")
                self.assertEqual(active.retrieve(QUERY).status, Status.OK)
                session.finish_worker()
                reopened = HuntSession(reader, "outage", "episode", 1)
                reason = "missing audit entry" if operation == "INSERT" else "unfinished audit entry"
                with self.assertRaisesRegex(UnverifiedTraceError, reason):
                    freeze_retrieval(reopened, "episode", 1)

    def test_only_a_completed_correctly_bound_zero_call_rollout_freezes_empty(self):
        store = Store(":memory:")
        self.addCleanup(store.close)
        reader = store.reader(CONTEXT, read_grant)
        session = HuntSession(reader, "zero", "episode", 1)
        other = HuntSession(reader, "zero", "episode", 1)
        for episode, seed in (("other", 1), ("episode", 2), ("episode", True)):
            with self.assertRaisesRegex(UnverifiedTraceError, "binding mismatch"):
                freeze_retrieval(session, episode, seed)
        with self.assertRaisesRegex(UnverifiedTraceError, "unfinished worker"):
            freeze_retrieval(session, "episode", 1)
        other.finish_worker()
        empty = {"queries": 0, "trace": []}
        self.assertEqual(freeze_retrieval(session, "episode", 1), empty)
        sealed = HuntSession(reader, "zero", "episode", 1)
        refused = retriever("active-query-first", sealed).retrieve(QUERY)
        self.assertEqual((refused.status, refused.observations), (Status.CLOSED, ()))
        self.assertEqual(freeze_retrieval(sealed, "episode", 1), empty)
        live = HuntSession(reader, "one-empty-search", "episode", 1)
        result = retriever("active-query-first", live).retrieve(QUERY)
        self.assertEqual(result.model_message(), {"kind": "tool_result", "observations": []})
        with self.assertRaisesRegex(UnverifiedTraceError, "binding mismatch"):
            freeze_retrieval(live, "episode", 2)
        self.assertEqual(freeze_retrieval(live, "episode", 1)["queries"], 1)

    def test_crashed_worker_remains_unverified_after_reopening_database(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.db"
            store = Store(path)
            try:
                session = HuntSession(store.reader(CONTEXT, read_grant), "crash", "episode", 1)
                self.assertEqual(retriever("active-query-first", session).retrieve(QUERY).status, Status.OK)
            finally:
                store.close()  # No dispatch receipt: the worker stopped before declaring its total.
            reopened = Store(path)
            try:
                resumed = HuntSession(reopened.reader(CONTEXT, read_grant), "crash", "episode", 1)
                self.assertEqual(len(resumed.audit("episode", 1)), 1)
                with self.assertRaisesRegex(UnverifiedTraceError, "unfinished worker"):
                    freeze_retrieval(resumed, "episode", 1)
            finally:
                reopened.close()

    def test_file_backed_export_measures_actual_scoped_rows_and_live_grants(self):
        measure_export = import_module("experiments.E123-real-telemetry-transfer.measure_export").measure_export
        with TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "evidence.db")
            try:
                ctx = CONTEXT | {"data_scope": [SOURCES[0].index]}
                grant = read_grant(ctx)
                store.ingest(SOURCES[0], "evt-42", RAW[0])
                store.ingest(SOURCES[1], "evt-42", RAW[1])
                view = store.reader(ctx, lambda: grant).snapshot()
                store.ingest(SOURCES[0], "late", json.dumps(json.loads(RAW[0]) | {"_id": "late"}).encode())
                statements = []
                store.db.set_trace_callback(statements.append)
                rows, metrics = measure_export(view, "inc-1")
                self.assertEqual(metrics["sql_selects"], sum(s.lstrip().upper().startswith("SELECT") for s in statements))
                self.assertEqual(rows, freeze_evidence(view, "inc-1"))
                self.assertEqual((metrics["records"], metrics["records_with_host_and_time"]), (3, 0))
                self.assertTrue(all(metrics[key] > 0 for key in ("sql_selects", "grant_lookups", "seconds")))
                grant = None
                with self.assertRaises(PermissionError):
                    measure_export(view, "inc-1")
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
