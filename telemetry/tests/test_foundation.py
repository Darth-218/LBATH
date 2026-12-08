import json
import sqlite3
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
        self.assertNotIn(pending[0]["record_id"], [r.record_id for r in self.reader.snapshot().iter_records("inc-1")])
        self.assertEqual(len(self.tools().search(QUERY).observations), 4)

    def test_wazuh_audit_uses_the_kernel_clock_and_grouped_execve(self):
        source = SOURCES[1]
        hit = json.loads(RAW[1])
        alert = hit["_source"]
        audit = alert["data"]["audit"]
        # Wazuh's v4.12 USER_AUTH decoder supplies a serial, not the kernel clock or res.
        self.assertEqual(audit["id"], "813")
        self.assertNotIn("res", audit)
        alert["full_log"] = alert["full_log"].replace("res=failed", "res=success")
        event = normalize(source, hit["_id"], json.dumps(hit).encode())
        self.assertEqual((event.timestamp, event.code), ("2026-04-01T12:00:02.250000Z", "auth.login_success"))
        audit["id"] = "814"
        with self.assertRaises(ValueError):
            normalize(source, hit["_id"], json.dumps(hit).encode())
        del alert["full_log"]
        audit.update(id="813", res="failed")
        with self.assertRaises(ValueError):
            normalize(source, hit["_id"], json.dumps(hit).encode())
        audit["id"] = "1775044802.250:813"  # Earlier collector shape.
        self.assertEqual(normalize(source, hit["_id"], json.dumps(hit).encode()).code, "auth.login_failed")

        raw = (Path(__file__).with_name("fixtures") / "wazuh-exec.json").read_bytes()
        record_id = self.store.ingest(source, "evt-exec", raw)
        result = self.tools().search(replace(QUERY, code="process.exec"))
        self.assertEqual([o.record_id for o in result.observations], [record_id])
        self.assertEqual(normalize(source, "evt-exec", raw).timestamp, "2026-04-01T12:00:05.125000Z")
        syscall = json.loads(raw)
        del syscall["_source"]["data"]["audit"]["execve"]
        with self.assertRaises(ValueError):
            normalize(source, "evt-exec", json.dumps(syscall).encode())

    def test_cloudtrail_requires_management_classification_or_a_registered_partition(self):
        source = SOURCES[2]
        trusted_partition = replace(source, management_only=True)
        record = json.loads(RAW[2])
        del record["eventCategory"], record["managementEvent"]
        unclassified = json.dumps(record).encode()
        with self.assertRaises(ValueError):
            normalize(source, "evt-42", unclassified)
        self.assertEqual(normalize(trusted_partition, "evt-42", unclassified).code, "cloud.api_read")
        for marker in ({"eventCategory": "Management"}, {"managementEvent": True}):
            event = normalize(source, "evt-42", json.dumps(record | marker).encode())
            self.assertEqual(event.code, "cloud.api_read")
        for registration in (source, trusted_partition):
            for fields in ({"eventCategory": "Data", "managementEvent": False},
                           {"eventCategory": "Management", "managementEvent": False},
                           {"eventCategory": "Data", "managementEvent": True}):
                with self.subTest(fields=fields, partition=registration.management_only), self.assertRaises(ValueError):
                    normalize(registration, "evt-42", json.dumps(record | fields).encode())

    def test_opensearch_retry_preserves_first_capture_and_rejects_document_or_version_changes(self):
        first = json.loads(RAW[0]) | {"_id": "retry", "_version": 2, "_seq_no": 9, "_primary_term": 1}
        source = SOURCES[0]
        original = json.dumps(first).encode()
        record_id = self.store.ingest(source, "retry", original)
        replay = first | {"_score": None, "sort": [12], "highlight": {"example": ["hit"]}}
        self.assertEqual(self.store.ingest(source, "retry", json.dumps(replay, sort_keys=True).encode()), record_id)
        for change in ({"_seq_no": 10}, {"_version": 3}, {"_primary_term": True},
                       {"_source": first["_source"] | {"sort": ["part of the document"]}}):
            with self.subTest(keys=list(change)), self.assertRaisesRegex(ValueError, "conflicting evidence"):
                self.store.ingest(source, "retry", json.dumps(replay | change).encode())
        rows = [r for r in self.reader.chain_of_custody("inc-1") if r["event_id"] == "retry"]
        self.assertEqual([r["layer"] for r in rows], ["raw", "normalized", "summary"])
        citation = {key: rows[0][key] for key in ("record_id", "source_index", "event_id")}
        grant = {"operation": "evidence.inspect_raw", "context": CONTEXT, "purpose": "review-retry"}
        self.assertEqual(self.store.inspect_raw(CONTEXT, lambda: grant, citation), original)

    def test_retry_revision_and_reopen_preserve_lineage_and_byte_custody(self):
        source = SOURCES[0]
        self.assertEqual(self.store.ingest(source, "evt-42", RAW[0]), self.ids[0])
        self.assertEqual(self.store.ingest(source, "evt-42", RAW[0].rstrip()), self.ids[0])
        with self.assertRaisesRegex(ValueError, "conflicting evidence"):
            self.store.ingest(SOURCES[-1], "evt-42", RAW[-1].rstrip())
        writer = replace(source, collector="review-writer")
        handle = self.store.append_summary(writer, "evt-42", self.ids[0], "Revised interpretation.")
        self.assertEqual(handle, self.store.append_summary(writer, "evt-42", self.ids[0], "Revised interpretation."))
        with self.assertRaises(PermissionError):
            self.store.append_summary(writer, "evt-42", self.ids[2], "Mismatched parent")
        reopened = Store(self.path)
        self.addCleanup(reopened.close)
        reader = reopened.reader(CONTEXT, read_grant)
        records = reader.snapshot().iter_records("inc-1")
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
        self.assertEqual(len(narrow.snapshot().iter_records("inc-1")), 3)
        with self.assertRaises(PermissionError):
            narrow.iter_records("another-incident")
        for change in ({"org_id": "other"}, {"incident_id": "other"}):
            ctx = CONTEXT | change
            other = self.store.reader(ctx, lambda: read_grant(ctx))
            self.assertEqual(other.snapshot().iter_records(ctx["incident_id"]), [])
            with self.assertRaises(PermissionError):
                other.observations(self.ids[:1])

    def test_omitted_source_cannot_lower_finding_scope_even_after_restart(self):
        both = CONTEXT | {"data_scope": CONTEXT["data_scope"][:2]}
        only_a = both | {"data_scope": both["data_scope"][:1]}
        writer = {"operation": "finding.append", "context": both}
        hunt = ReadTools(self.store.reader(both, lambda: read_grant(both)), "mixed", "episode", 3)
        self.assertCountEqual([o.record_id for o in hunt.search(QUERY).observations], self.ids[:2])
        text = "Interpretation of the endpoint and audit observations."
        finding = self.store.save_finding(hunt.evidence, lambda: writer, "mixed", text, self.ids[:1])
        self.assertEqual([c["source_index"] for c in finding["citations"]], only_a["data_scope"])
        reopened = Store(self.path)
        self.addCleanup(reopened.close)
        full_reader = reopened.reader(both, lambda: read_grant(both))
        self.assertEqual(full_reader.finding("mixed"), finding)
        scoped = reopened.reader(only_a, lambda: read_grant(only_a))
        with self.assertRaises(PermissionError):
            scoped.finding("mixed")
        # Narrowing the request with the same writer capability cannot relabel its text.
        reopened.save_finding(scoped, lambda: writer, "narrow-request", text, self.ids[:1])
        with self.assertRaises(PermissionError):
            scoped.finding("narrow-request")
        self.assertEqual(full_reader.finding("narrow-request")["text"], text)
        local_writer = writer | {"context": only_a}
        with self.assertRaises(PermissionError):
            reopened.save_finding(full_reader, lambda: local_writer, "mixed", text, self.ids[:1])
        with self.assertRaises(PermissionError):
            reopened.save_finding(scoped, lambda: local_writer, "mixed", text, self.ids[:1])
        single = reopened.save_finding(scoped, lambda: local_writer, "only-a", "Endpoint only", self.ids[:1])
        self.assertEqual(scoped.finding("only-a"), single)

    def test_hunt_checkpoint_survives_late_ingest_revisions_and_worker_restart(self):
        old = self.tools()
        records = old.evidence.iter_records("inc-1")
        custody = old.evidence.chain_of_custody("inc-1")
        late = json.dumps(json.loads(RAW[2]) | {"eventID": "late"}).encode()
        late_id = self.store.ingest(SOURCES[2], "late", late)
        revision = self.store.append_summary(SOURCES[0], "evt-42", self.ids[0], "Later interpretation")
        reopened = Store(self.path)
        self.addCleanup(reopened.close)
        reader = reopened.reader(CONTEXT, read_grant)
        resumed = ReadTools(reader, "hunt-1", "episode-1", 1)
        for hunt in (old, resumed):
            self.assertEqual(hunt.evidence.iter_records("inc-1"), records)
            self.assertEqual(hunt.evidence.chain_of_custody("inc-1"), custody)
            self.assertNotIn(late_id, [o.record_id for o in hunt.search(QUERY).observations])
            self.assertEqual(retriever("fixed-rag", hunt, [late_id]).retrieve(QUERY).status, Status.DENIED)
        fresh = ReadTools(reader, "next", "episode-2", 1)
        self.assertIn(late_id, [o.record_id for o in fresh.search(QUERY).observations])
        self.assertIn(revision, [r.record_id for r in fresh.evidence.iter_records("inc-1")])
        with self.assertRaisesRegex(ValueError, "checkpoint mismatch"):
            ReadTools(fresh.evidence, "hunt-1", "episode-1", 1)
        with self.assertRaisesRegex(ValueError, "export requires"):
            reader.iter_records("inc-1")

    def test_legacy_store_preserves_records_without_inventing_provenance(self):
        legacy_path = self.path.with_name("legacy.db")
        legacy = sqlite3.connect(legacy_path)
        try:
            legacy.execute("ATTACH DATABASE ? AS current", (str(self.path),))
            # Create the three affected tables with the original columns/keys.
            legacy.executescript("""
                CREATE TABLE records AS SELECT org,incident,source,native,layer,id,parent,payload,sha,writer,
                    recorded,at,code FROM current.records ORDER BY ingest_seq;
                CREATE UNIQUE INDEX records_id ON records(id);
                CREATE TABLE hunts(id TEXT PRIMARY KEY, binding BLOB NOT NULL, used INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE findings(org TEXT, incident TEXT, id TEXT, document BLOB NOT NULL, writer TEXT NOT NULL,
                    recorded TEXT NOT NULL, PRIMARY KEY(org,incident,id));
            """)
            with legacy:
                self.tools()
                legacy.execute("INSERT INTO hunts SELECT id,binding,used FROM current.hunts")
                legacy.execute("INSERT INTO findings VALUES ('org-a','inc-1','old','{}','analyst-1','earlier')")
        finally:
            legacy.close()
        upgraded = Store(legacy_path)
        self.addCleanup(upgraded.close)
        reader = upgraded.reader(CONTEXT, read_grant)
        with self.assertRaisesRegex(ValueError, "no recorded evidence checkpoint"):
            ReadTools(reader, "hunt-1", "episode-1", 1)
        with self.assertRaises(PermissionError):
            reader.finding("old")
        hunt = ReadTools(reader, "new-hunt", "episode-1", 1)
        self.assertEqual(hunt.evidence.iter_records("inc-1"), self.reader.snapshot().iter_records("inc-1"))
        self.assertEqual(upgraded.ingest(SOURCES[0], "evt-42", RAW[0]), self.ids[0])
        self.assertEqual(reader.chain_of_custody("inc-1"), self.reader.chain_of_custody("inc-1"))

    def test_raw_pending_at_checkpoint_cannot_become_citable_retroactively(self):
        source = SOURCES[2]
        cloud = json.loads(RAW[2]) | {"eventID": "pending"}
        del cloud["eventCategory"], cloud["managementEvent"]
        raw = json.dumps(cloud).encode()
        with self.assertRaises(ValueError):
            self.store.ingest(source, "pending", raw)
        hunt = self.tools()
        records = hunt.evidence.iter_records("inc-1")
        custody = hunt.evidence.chain_of_custody("inc-1")
        pending = [r for r in custody if r["event_id"] == "pending"]
        self.assertEqual([r["layer"] for r in pending], ["raw"])
        self.store.ingest(replace(source, management_only=True), "pending", raw)
        self.assertEqual(hunt.evidence.iter_records("inc-1"), records)
        self.assertEqual(hunt.evidence.chain_of_custody("inc-1"), custody)
        with self.assertRaises(PermissionError):
            hunt.evidence._citation(pending[0]["record_id"])
        self.assertEqual(len(self.reader.snapshot().iter_records("inc-1")), len(records) + 3)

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
        with self.assertRaisesRegex(ValueError, "trace-grep unverified"):
            tools.iter_queries("episode-1", 1)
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
        calls = 0

        def revoke():
            nonlocal calls
            calls += 1
            return None if calls >= 5 else read_grant()

        self.reader._grant = revoke
        tools = self.tools()
        result = tools.search(replace(QUERY, limit=1))
        self.assertEqual((result.status, result.observations), (Status.DENIED, ()))
        tools.evidence._grant = read_grant
        with self.store.db:
            self.store.db.execute("UPDATE records SET payload=? WHERE id=?", (b"changed", self.ids[0]))
        self.assertEqual(tools.search(replace(QUERY, code="process.start")).status, Status.INTEGRITY)
        tools.evidence._grant = lambda: (_ for _ in ()).throw(TimeoutError())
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
