import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from datetime import datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from zoneinfo import ZoneInfo

from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from referencing import Registry, Resource

from telemetry.normalize import SCHEMA, UTC, Source, event_window, evidence, normalize
from telemetry.retrieval import retriever
from telemetry.store import Store
from telemetry.tools import ReadTools, Search, Status


RAW = (Path(__file__).with_name("fixtures") / "sources.jsonl").read_bytes().splitlines(keepends=True)
SOURCES = [Source("org-a", "inc-1", index, adapter, "fixture-collector") for index, adapter in (
    (".ds-wazuh-endpoint-000001", "opensearch"), ("wazuh-audit-000001", "opensearch"),
    ("lab-cloudtrail", "cloudtrail"), ("lab-zeek-conn", "zeek"))]
START = datetime(2026, 4, 1, 12, tzinfo=UTC)
QUERY = Search(START, START + timedelta(seconds=10))
CONTEXT = {"org_id": "org-a", "incident_id": "inc-1", "user_id": "analyst-1",
           "role": "analyst", "data_scope": [s.index for s in SOURCES]}


def read_grant(ctx=CONTEXT):
    return {"operation": "evidence.read", "context": ctx}


class FoundationTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "evidence.db"
        self.store = Store(self.path)
        self.addCleanup(self.store.close)
        self.grant = read_grant()
        self.reader = self.store.reader(CONTEXT, lambda: self.grant)
        self.ids = [self.store.ingest(source, "evt-42", raw) for source, raw in zip(SOURCES, RAW)]

    def tools(self, **kwargs):
        return ReadTools(self.reader, "hunt-1", "episode-1", 1, **kwargs)

    def write_finding(self, handles, text="Analyst interpretation"):
        return self.store.save_finding(self.reader, lambda: {"operation": "finding.append", "context": CONTEXT},
                                       "finding-1", text, handles)

    def test_all_source_families_match_the_closed_schema(self):
        registry = Registry().with_resource(evidence.SCHEMA.schema["$id"], Resource.from_contents(evidence.SCHEMA.schema))
        Draft202012Validator.check_schema(SCHEMA)
        validator = Draft202012Validator(SCHEMA, registry=registry, format_checker=FormatChecker())
        expected = [("sysmon", "process.start", "01.125000"), ("auditd", "auth.login_failed", "02.250000"),
                    ("cloudtrail", "cloud.api_read", "03.000000"), ("zeek", "network.flow", "04.375000")]
        for source, raw, (family, code, seconds) in zip(SOURCES, RAW, expected):
            with self.subTest(family=family):
                event = normalize(source, "evt-42", raw)
                self.assertEqual((event.source_index, event.event_id, event.family, event.code),
                                 (source.index, "evt-42", family, code))
                self.assertEqual(event.timestamp, f"2026-04-01T12:00:{seconds}Z")
                validator.validate(asdict(event))
                self.assertFalse(validator.is_valid(asdict(event) | {"comment": "unreviewed"}))
        flow = normalize(SOURCES[-1], "evt-42", RAW[-1])
        self.assertEqual(flow.duration_seconds, 0.125)
        self.assertFalse(validator.is_valid(asdict(flow) | {"code": "process.start"}))

    def test_windows_preserve_short_events_and_cap_expansion(self):
        for duration, expansions, width in [(0.125, 0, 10), (None, 0, 60), (5, 2, 40), (75, 4, 600)]:
            start, end = event_window(START, duration, expansions)
            self.assertEqual(end - start, timedelta(seconds=width))
            self.assertEqual(START - start, end - START)
        with self.assertRaises(ValueError):
            event_window(START, None, 5)
        with self.assertRaises(ValueError):
            event_window(START.replace(tzinfo=None), 1)
        repeated_hour = datetime(2026, 11, 1, 1, 15, fold=1, tzinfo=ZoneInfo("America/New_York"))
        self.assertEqual(event_window(repeated_hour, 1)[0], repeated_hour.astimezone(UTC) - timedelta(seconds=5))
        tools = self.tools()
        edge = START + timedelta(seconds=1, milliseconds=125)
        self.assertEqual(tools.search(Search(START, edge)).observations, ())
        self.assertEqual(tools.search(Search(edge, edge + timedelta(microseconds=1))).observations[0].record_id,
                         self.ids[0])

    def test_invalid_source_or_clock_does_not_become_a_hunt_observation(self):
        with self.assertRaises(ValueError):
            replace(SOURCES[0], index=".ds-wazuh-*")
        for source, raw in zip(SOURCES, RAW):
            with self.subTest(adapter=source.adapter), self.assertRaises(ValueError):
                normalize(source, "wrong-locator", raw)
        with self.assertRaises(ValueError):
            normalize(SOURCES[2], "", json.dumps(json.loads(RAW[2]) | {"eventID": ""}).encode())
        cloud = json.loads(RAW[2]) | {"eventID": "bad", "eventTime": "2026-04-01T12:00:00"}
        with self.assertRaises(ValueError):
            self.store.ingest(SOURCES[2], "bad", json.dumps(cloud).encode())
        pending = [r for r in self.reader.chain_of_custody("inc-1") if r["event_id"] == "bad"]
        self.assertEqual([r["layer"] for r in pending], ["raw"])
        self.assertNotIn(pending[0]["record_id"], [r.record_id for r in self.reader.iter_records("inc-1")])
        self.assertEqual(len(self.tools().search(QUERY).observations), 4)

    def test_retry_revision_and_reopen_preserve_lineage_and_byte_custody(self):
        source = SOURCES[0]
        self.assertEqual(self.store.ingest(source, "evt-42", RAW[0]), self.ids[0])
        with self.assertRaisesRegex(ValueError, "conflicting evidence"):
            self.store.ingest(source, "evt-42", RAW[0].rstrip())
        writer = replace(source, collector="review-writer")
        handle = self.store.append_summary(writer, "evt-42", self.ids[0], "Revised interpretation.")
        self.assertEqual(handle, self.store.append_summary(writer, "evt-42", self.ids[0], "Revised interpretation."))
        with self.assertRaises(PermissionError):
            self.store.append_summary(writer, "evt-42", self.ids[2], "Mismatched parent")
        reopened = Store(self.path)
        self.addCleanup(reopened.close)
        reader = reopened.reader(CONTEXT, read_grant)
        records = reader.iter_records("inc-1")
        self.assertEqual((len(records), len({r.event_id for r in records})), (13, 4))
        custody = {r["record_id"]: r for r in reader.chain_of_custody("inc-1")}
        self.assertEqual((custody[handle]["parent_id"], custody[handle]["writer"]), (self.ids[0], "review-writer"))
        raw = custody[custody[self.ids[0]]["parent_id"]]
        self.assertEqual((raw["writer"], raw["event_id"], raw["source_index"]),
                         ("fixture-collector", "evt-42", source.index))
        citation = {k: raw[k] for k in ("record_id", "source_index", "event_id")}
        with self.assertRaises(PermissionError):
            reopened.inspect_raw(CONTEXT, read_grant, citation)
        inspection = {"context": CONTEXT, "operation": "evidence.inspect_raw", "purpose": "review-case-1"}
        self.assertEqual(reopened.inspect_raw(CONTEXT, lambda: inspection, citation), RAW[0])
        with self.assertRaises(PermissionError):
            reopened.inspect_raw(CONTEXT, lambda: inspection, citation | {"source_index": SOURCES[1].index})
        with self.assertRaises(PermissionError):
            reopened.inspect_raw(CONTEXT | {"user_id": "forged"}, lambda: inspection, citation)
        self.assertEqual([r[0] for r in reopened.db.execute("SELECT decision FROM raw_inspections ORDER BY rowid")],
                         ["denied", "allowed", "denied", "denied"])
        self.assertEqual(reopened.db.execute("SELECT principal FROM raw_inspections ORDER BY rowid DESC LIMIT 1")
                         .fetchone()[0], CONTEXT["user_id"])

    def test_findings_are_append_only_require_authority_and_resolve_every_citation(self):
        with self.assertRaises(ValidationError):
            self.write_finding([])
        with self.assertRaises(PermissionError):
            self.store.save_finding(self.reader, read_grant, "f", "claim", self.ids)
        with self.assertRaises(PermissionError):
            self.write_finding([self.ids[0], "unknown"])
        finding = self.write_finding(self.ids[:2])
        self.assertEqual(finding, self.write_finding(self.ids[:2]))
        self.assertEqual(self.reader.finding("finding-1"), finding)
        self.assertEqual([c["source_index"] for c in finding["citations"]], CONTEXT["data_scope"][:2])
        with self.assertRaises(ValueError):
            self.write_finding(self.ids[:2], text="overwrite")
        narrow = self.store.reader(CONTEXT | {"data_scope": [SOURCES[0].index]}, read_grant)
        with self.assertRaises(PermissionError):
            narrow.finding("finding-1")
        self.assertEqual(len(narrow.iter_records("inc-1")), 3)
        with self.assertRaises(PermissionError):
            narrow.iter_records("another-incident")
        for change in ({"org_id": "other"}, {"incident_id": "other"}):
            ctx = CONTEXT | change
            other = self.store.reader(ctx, lambda: read_grant(ctx))
            self.assertEqual(other.iter_records(ctx["incident_id"]), [])
            with self.assertRaises(PermissionError):
                other.observations(self.ids[:1])

    def test_wazuh_and_zeek_search_limits_sanitization_and_errors(self):
        tools = self.tools(max_calls=6)
        schema = evidence.SCHEMA.evolve(schema={"$ref": "#/$defs/modelMessage"})
        for code, expected in (("network.flow", self.ids[-1]), ("process.start", self.ids[0])):
            result = tools.search(replace(QUERY, code=code))
            self.assertEqual(result.status, Status.OK)
            self.assertEqual(result.model_message()["observations"], [{"record_id": expected, "code": code}])
            schema.validate(result.model_message())
        limited = tools.search(replace(QUERY, limit=1))
        self.assertTrue(limited.truncated)
        self.assertEqual([o.record_id for o in limited.observations], self.ids[-1:])
        for invalid in (replace(QUERY, code="private-log-text"), replace(QUERY, limit=True), {"sql": "unsupported"}):
            rejected = tools.search(invalid)
            self.assertEqual((rejected.status, rejected.observations), (Status.INVALID, ()))
        self.assertEqual(tools.search(QUERY).status, Status.BUDGET)
        trace = tools.audit("episode-1", 1)
        self.assertEqual([entry.status for entry in trace], ["ok"] * 3 + ["invalid_request"] * 3 + ["budget_exhausted"])
        self.assertNotIn("private-log-text", str(trace))
        self.assertEqual(tools.iter_queries("episode-1", 1), [])
        self.assertEqual(tools.audit("episode-1", 2), [])

    def test_fixed_rag_rechecks_all_pinned_ids_and_uses_the_same_budget(self):
        tools = self.tools(max_calls=3)
        fixed = retriever("fixed-rag", tools, self.ids[:2])
        query = replace(QUERY, code="network.flow", limit=1)
        self.assertEqual(fixed.retrieve(query).observations[0].record_id, self.ids[0])
        active = retriever("active-query-first", tools)
        self.assertEqual(active.retrieve(query).observations[0].record_id, self.ids[-1])
        bad = retriever("fixed-rag", tools, [self.ids[0], "missing"])
        self.assertEqual(bad.retrieve(query).status, Status.DENIED)
        self.assertEqual(fixed.retrieve(query).status, Status.BUDGET)
        trace = tools.iter_queries("episode-1", 1)
        self.assertEqual([e.strategy for e in trace[:2]], ["fixed-rag", "active-query-first"])
        self.assertEqual(trace[2].result_ids, ())
        self.assertEqual(json.loads(trace[1].query), query.parameters())
        self.grant = None
        with self.assertRaises(PermissionError):
            tools.iter_queries("episode-1", 1)

    def test_denial_at_release_and_corrupt_or_unavailable_backend_return_no_rows(self):
        tools = self.tools()
        calls = 0

        def revoke():
            nonlocal calls
            calls += 1
            return None if calls >= 4 else read_grant()

        self.reader._grant = revoke
        result = tools.search(replace(QUERY, limit=1))
        self.assertEqual((result.status, result.observations), (Status.DENIED, ()))
        self.reader._grant = read_grant
        with self.store.db:
            self.store.db.execute("UPDATE records SET payload=? WHERE id=?", (b"changed", self.ids[0]))
        self.assertEqual(tools.search(replace(QUERY, code="process.start")).status, Status.INTEGRITY)
        self.reader._grant = lambda: (_ for _ in ()).throw(TimeoutError())
        self.assertEqual(tools.search(QUERY).status, Status.TIMEOUT)
        self.store.close()
        self.assertEqual(tools.search(QUERY).status, Status.UNAVAILABLE)

    def test_parallel_workers_and_restarts_cannot_reset_the_hunt_budget(self):
        self.tools(max_calls=2)

        def call(_):
            store = Store(self.path)
            try:
                tools = ReadTools(store.reader(CONTEXT, read_grant), "hunt-1", "episode-1", 1, max_calls=2)
                return tools.search(QUERY).status
            finally:
                store.close()

        with ThreadPoolExecutor(max_workers=4) as pool:
            statuses = list(pool.map(call, range(8)))
        self.assertEqual(statuses.count(Status.OK), 2)
        self.assertEqual(statuses.count(Status.BUDGET), 6)
        with self.assertRaises(PermissionError):
            self.tools(max_calls=50)
        self.assertEqual(len(self.tools(max_calls=2).audit("episode-1", 1)), 8)


if __name__ == "__main__":
    unittest.main()
