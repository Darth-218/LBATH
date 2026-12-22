import json
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from datetime import datetime, timedelta
from inspect import signature
from pathlib import Path
from tempfile import TemporaryDirectory
from zoneinfo import ZoneInfo

from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from referencing import Registry, Resource

from telemetry.normalize import SCHEMA, UTC, Source, event_window, evidence, normalize
from telemetry.retrieval import retriever
from telemetry.store import Store, digest, handle
from telemetry.tools import HuntSession, Search, Status, UnverifiedTraceError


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


def inspection_grant(purpose, ctx=CONTEXT):
    return {"grant_version": "RAW-INSPECTION-v2", "operation": "evidence.inspect_raw", "context": ctx,
            "purpose": purpose, "subject_kind": "human", "channel": "restricted_analyst"}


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

    def session(self, **kwargs):
        return HuntSession(self.reader, "hunt-1", "episode-1", 1, **kwargs)

    def raw_citation(self):
        first = self.reader.chain_of_custody("inc-1")[0]
        self.assertEqual(first["layer"], "raw")
        return {key: first[key] for key in ("record_id", "source_index", "event_id")}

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
        tools = self.session().tools
        edge = START + timedelta(seconds=1, milliseconds=125)
        self.assertEqual(tools.search(Search(START, edge)).observations, ())
        self.assertEqual(tools.search(Search(edge, edge + timedelta(microseconds=1))).observations[0].record_id,
                         self.ids[0])

    def test_invalid_source_or_clock_does_not_become_a_hunt_observation(self):
        for invalid in (".ds-wazuh-*", "lab/../other", "lab/./other"):
            with self.subTest(index=invalid), self.assertRaises(ValueError):
                replace(SOURCES[0], index=invalid)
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
        self.assertEqual(len(self.session().tools.search(QUERY).observations), 4)

    def test_misrouted_bytes_are_quarantined_without_claiming_either_locator(self):
        claimed, actual = SOURCES[:2]
        native = "misrouted"
        delivery = json.dumps(json.loads(RAW[1]) | {"_id": native}).encode()
        for _ in range(2):
            with self.assertRaisesRegex(ValueError, "locator mismatch"):
                self.store.ingest(claimed, native, delivery)
        for source, raw in ((SOURCES[2], RAW[2]), (SOURCES[3], RAW[3]), (claimed, b"not a record")):
            with self.assertRaises(ValueError):
                self.store.ingest(source, native, raw)
        receipt = self.store.db.execute("""
            SELECT source,native,writer,sha,payload,reason FROM quarantined_deliveries WHERE sha=?
        """, (digest(delivery),)).fetchall()
        self.assertEqual([tuple(row) for row in receipt],
                         [(claimed.index, native, claimed.collector, digest(delivery), delivery, "unverified_locator")])
        self.assertFalse(any(row["event_id"] == native for row in self.reader.chain_of_custody("inc-1")))
        ctx = CONTEXT | {"data_scope": [claimed.index]}
        inspect = inspection_grant("verify-delivery", ctx)
        citation = {"source_index": claimed.index, "event_id": native,
                    "record_id": handle((claimed.org, claimed.incident, claimed.index, native), "raw", None, None)}
        with self.assertRaises(PermissionError):
            self.store.inspect_raw(ctx, lambda: inspect, citation)
        # Both registered collectors can still deliver their own document with this native ID.
        corrected = json.dumps(json.loads(RAW[0]) | {"_id": native}).encode()
        self.store.ingest(actual, native, delivery)
        self.store.ingest(claimed, native, corrected)
        self.assertEqual(self.store.inspect_raw(ctx, lambda: inspect, citation), corrected)
        with self.assertRaises(PermissionError):
            self.store.inspect_raw(ctx, lambda: inspect, citation | {"source_index": actual.index})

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
        result = self.session().tools.search(replace(QUERY, code="process.exec"))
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
        grant = inspection_grant("review-retry")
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
        inspection = inspection_grant("review-case-1")
        self.assertEqual(reopened.inspect_raw(CONTEXT, lambda: inspection, citation), RAW[0])
        with self.assertRaises(PermissionError):
            reopened.inspect_raw(CONTEXT, lambda: inspection, citation | {"source_index": SOURCES[1].index})
        with self.assertRaises(PermissionError):
            reopened.inspect_raw(CONTEXT | {"user_id": "forged"}, lambda: inspection, citation)
        rows = reopened.db.execute("SELECT * FROM raw_inspections ORDER BY rowid").fetchall()
        self.assertEqual([(r["purpose"], r["decision"], r["reason"]) for r in rows], [
            (None, "denied", "inspection_grant_required"), ("review-case-1", "allowed", "authorized"),
            ("review-case-1", "denied", "unresolved_record"), ("review-case-1", "denied", "scope_denied"),
        ])
        for row in rows:
            self.assertEqual((row["org"], row["incident"], row["principal"], row["role"]),
                             ("org-a", "inc-1", "analyst-1", "analyst"))
            self.assertEqual((row["operation"], row["record_id"]), ("evidence.inspect_raw", raw["record_id"]))

    def test_raw_inspection_requires_authority_claims_at_lookup_and_release(self):
        citation = self.raw_citation()
        grant = inspection_grant("verify-case")
        legacy = {key: grant[key] for key in ("operation", "purpose", "context")}
        claimed = CONTEXT | {"subject_kind": "human", "channel": "restricted_analyst"}
        cases = [
            (CONTEXT, legacy, "human_subject_required"),
            (claimed, legacy, "human_subject_required"),
            (CONTEXT, grant | {"subject_kind": "service"}, "human_subject_required"),
            (CONTEXT, grant | {"channel": "agent"}, "analyst_channel_required"),
            (CONTEXT, grant | {"grant_version": "unknown"}, "invalid_inspection_grant"),
            (CONTEXT, grant | {"purpose": ""}, "invalid_inspection_grant"),
            (claimed, grant, "scope_denied"),
        ]
        for request, issued, reason in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(PermissionError, "^evidence denied$"):
                self.store.inspect_raw(request, lambda: issued, citation)
        changing = iter([grant, grant | {"channel": "agent"}])
        with self.assertRaisesRegex(PermissionError, "^evidence denied$"):
            self.store.inspect_raw(CONTEXT, lambda: next(changing), citation)
        rows = self.store.db.execute("SELECT decision,reason,record_id FROM raw_inspections ORDER BY rowid")
        reasons = [reason for _, _, reason in cases] + ["grant_changed"]
        self.assertEqual([tuple(r) for r in rows], [("denied", reason, citation["record_id"]) for reason in reasons])

    def test_raw_inspection_outages_do_not_release_bytes_or_audit_untrusted_text(self):
        citation = self.raw_citation()

        def unavailable():
            raise TimeoutError("synthetic authority outage")

        with self.assertRaises(TimeoutError):
            self.store.inspect_raw(CONTEXT, unavailable, citation | {"record_id": "untrusted log text"})
        row = self.store.db.execute("""
            SELECT operation,decision,reason,principal,incident,record_id,purpose FROM raw_inspections
        """).fetchone()
        self.assertEqual(tuple(row), ("evidence.inspect_raw", "denied", "authority_unavailable", None, None, None, None))
        self.store.db.execute("""CREATE TEMP TRIGGER unavailable_audit BEFORE INSERT ON raw_inspections
                                 BEGIN SELECT RAISE(IGNORE); END""")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "missing raw inspection audit entry"):
            self.store.inspect_raw(CONTEXT, lambda: inspection_grant("verify-case"), citation)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM raw_inspections").fetchone()[0], 1)

    def test_v2_audit_upgrade_preserves_rows_without_inventing_reasons(self):
        citation = self.raw_citation()
        self.store.db.executescript("""
            DROP TABLE raw_inspections;
            CREATE TABLE raw_inspections (recorded TEXT, org TEXT, incident TEXT, principal TEXT, role TEXT,
                                          record_id TEXT, purpose TEXT, decision TEXT);
            PRAGMA user_version=2;
        """)
        history = [
            ("original receipt", "org-a", "inc-1", "analyst-1", "analyst", citation["record_id"], "verify-case", "allowed"),
            ("other receipt", None, None, None, None, None, None, "denied"),
        ]
        with self.store.db:
            self.store.db.executemany("INSERT INTO raw_inspections VALUES (?,?,?,?,?,?,?,?)", history)
        upgraded = Store(self.path)
        self.addCleanup(upgraded.close)
        self.assertEqual(upgraded.db.execute("PRAGMA user_version").fetchone()[0], 3)
        self.assertEqual(upgraded.inspect_raw(CONTEXT, lambda: inspection_grant("recheck"), citation), RAW[0])
        rows = upgraded.db.execute("SELECT * FROM raw_inspections ORDER BY rowid").fetchall()
        self.assertEqual([tuple(r) for r in rows[:-1]], [(*old, "evidence.inspect_raw", None) for old in history])
        self.assertEqual((rows[-1]["decision"], rows[-1]["reason"]), ("allowed", "authorized"))

    def test_findings_are_append_only_require_authority_and_resolve_every_citation(self):
        with self.assertRaises(ValidationError):
            self.write_finding([])
        with self.assertRaises(PermissionError):
            self.store.save_finding(self.reader, read_grant, "f", "claim", self.ids)
        with self.assertRaises(PermissionError):
            self.write_finding([self.ids[0], "unknown"])
        reference = self.write_finding(self.ids[:2])
        self.assertIsInstance(reference, str)
        self.assertEqual(reference, self.write_finding(self.ids[:2]))
        finding = self.reader.resolve_finding(reference)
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
            with self.assertRaises(PermissionError):
                other.resolve_finding(reference)

    def test_omitted_source_cannot_lower_finding_scope_even_after_restart(self):
        both = CONTEXT | {"data_scope": CONTEXT["data_scope"][:2]}
        only_a = both | {"data_scope": both["data_scope"][:1]}
        writer = {"operation": "finding.append", "context": both}
        hunt = HuntSession(self.store.reader(both, lambda: read_grant(both)), "mixed", "episode", 3)
        self.assertCountEqual([o.record_id for o in hunt.tools.search(QUERY).observations], self.ids[:2])
        text = "Interpretation of the endpoint and audit observations."
        reference = self.store.save_finding(hunt.evidence, lambda: writer, "mixed", text, self.ids[:1])
        reopened = Store(self.path)
        self.addCleanup(reopened.close)
        full_reader = reopened.reader(both, lambda: read_grant(both))
        finding = full_reader.resolve_finding(reference)
        self.assertEqual(finding["text"], text)
        self.assertEqual([c["source_index"] for c in finding["citations"]], only_a["data_scope"])
        scoped = reopened.reader(only_a, lambda: read_grant(only_a))
        with self.assertRaises(PermissionError):
            scoped.finding("mixed")
        with self.assertRaises(PermissionError):
            scoped.resolve_finding(reference)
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
        self.assertEqual(scoped.resolve_finding(single), scoped.finding("only-a"))

    def test_hunt_checkpoint_survives_late_ingest_revisions_and_worker_restart(self):
        old = self.session()
        records = old.evidence.iter_records("inc-1")
        custody = old.evidence.chain_of_custody("inc-1")
        late = json.dumps(json.loads(RAW[2]) | {"eventID": "late"}).encode()
        late_id = self.store.ingest(SOURCES[2], "late", late)
        revision = self.store.append_summary(SOURCES[0], "evt-42", self.ids[0], "Later interpretation")
        reopened = Store(self.path)
        self.addCleanup(reopened.close)
        reader = reopened.reader(CONTEXT, read_grant)
        resumed = HuntSession(reader, "hunt-1", "episode-1", 1)
        for hunt in (old, resumed):
            with self.assertRaises(PermissionError):
                retriever("fixed-rag", hunt, [late_id])
        for hunt in (old, resumed):
            self.assertEqual(hunt.evidence.iter_records("inc-1"), records)
            self.assertEqual(hunt.evidence.chain_of_custody("inc-1"), custody)
            self.assertNotIn(late_id, [o.record_id for o in hunt.tools.search(QUERY).observations])
        fresh = HuntSession(reader, "next", "episode-2", 1)
        self.assertIn(late_id, [o.record_id for o in fresh.tools.search(QUERY).observations])
        self.assertIn(revision, [r.record_id for r in fresh.evidence.iter_records("inc-1")])
        with self.assertRaisesRegex(ValueError, "checkpoint mismatch"):
            HuntSession(fresh.evidence, "hunt-1", "episode-1", 1)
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
                self.session()
                legacy.execute("INSERT INTO hunts SELECT id,binding,used FROM current.hunts")
                legacy.execute("INSERT INTO findings VALUES ('org-a','inc-1','old','{}','analyst-1','earlier')")
        finally:
            legacy.close()
        upgraded = Store(legacy_path)
        self.addCleanup(upgraded.close)
        reader = upgraded.reader(CONTEXT, read_grant)
        with self.assertRaisesRegex(ValueError, "no recorded evidence checkpoint"):
            HuntSession(reader, "hunt-1", "episode-1", 1)
        with self.assertRaises(PermissionError):
            reader.finding("old")
        hunt = HuntSession(reader, "new-hunt", "episode-1", 1)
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
        hunt = self.session()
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

    def test_v1_upgrade_retires_unattested_raw_and_preserves_scoped_findings(self):
        reference = self.write_finding(self.ids[:1])
        self.session().tools.search(QUERY)
        claimed = SOURCES[0]
        native = "v1-unverified"
        locator = (claimed.org, claimed.incident, claimed.index, native)
        stale = handle(locator, "raw", None, None)
        wrong_bytes = json.dumps(json.loads(RAW[1]) | {"_id": native}).encode()
        path = self.path.with_name("v1.db")
        legacy = sqlite3.connect(path)
        try:
            legacy.execute("ATTACH DATABASE ? AS current", (str(self.path),))
            legacy.executescript("""
                CREATE TABLE records AS SELECT * FROM current.records;
                CREATE UNIQUE INDEX records_id ON records(id);
                CREATE UNIQUE INDEX records_sequence ON records(ingest_seq);
                CREATE TABLE findings AS SELECT org,incident,id,document,writer,recorded,required_scope
                    FROM current.findings;
                CREATE UNIQUE INDEX finding_ids ON findings(org,incident,id);
                CREATE TABLE hunts(id TEXT PRIMARY KEY,binding BLOB NOT NULL,used INTEGER DEFAULT 0,evidence_cutoff INTEGER);
                INSERT INTO hunts SELECT id,binding,used,evidence_cutoff FROM current.hunts;
                CREATE TABLE calls AS SELECT seq,hunt,strategy,query,status,ids,recorded FROM current.calls;
                PRAGMA user_version=1;
            """)
            with legacy:
                legacy.execute("""
                    INSERT INTO records(org,incident,source,native,layer,id,payload,sha,writer,recorded,ingest_seq)
                    VALUES (?,?,?,?,'raw',?,?,?,?,'original receipt',(SELECT MAX(ingest_seq)+1 FROM records))
                """, (*locator, stale, wrong_bytes, digest(wrong_bytes), claimed.collector))
                legacy.execute("UPDATE hunts SET evidence_cutoff=(SELECT MAX(ingest_seq) FROM records)")
        finally:
            legacy.close()
        upgraded = Store(path)
        self.addCleanup(upgraded.close)
        reader = upgraded.reader(CONTEXT, read_grant)
        receipt = upgraded.db.execute("""
            SELECT payload,recorded,writer,reason FROM quarantined_deliveries WHERE original_id=?
        """, (stale,)).fetchone()
        self.assertEqual(tuple(receipt), (wrong_bytes, "original receipt", claimed.collector, "legacy_unverified"))
        self.assertEqual(reader.resolve_finding(reference), self.reader.finding("finding-1"))
        legacy_hunt = HuntSession(reader, "hunt-1", "episode-1", 1)
        self.assertEqual(len(legacy_hunt.audit("episode-1", 1)), 1)
        with self.assertRaisesRegex(UnverifiedTraceError, "no dispatch receipts"):
            legacy_hunt.iter_queries("episode-1", 1)

        before = legacy_hunt.evidence.chain_of_custody("inc-1")
        corrected = json.dumps(json.loads(RAW[0]) | {"_id": native}).encode()
        updated = upgraded.ingest(claimed, native, corrected)
        self.assertEqual(legacy_hunt.evidence.chain_of_custody("inc-1"), before)
        current = {r["record_id"]: r for r in reader.chain_of_custody("inc-1")}
        raw_id = current[updated]["parent_id"]
        self.assertNotEqual(raw_id, stale)
        inspect = inspection_grant("review-migration")
        citation = {"record_id": stale, "source_index": claimed.index, "event_id": native}
        with self.assertRaises(PermissionError):
            upgraded.inspect_raw(CONTEXT, lambda: inspect, citation)
        self.assertEqual(upgraded.inspect_raw(CONTEXT, lambda: inspect, citation | {"record_id": raw_id}), corrected)
        self.assertIn(raw_id, [r.record_id for r in reader.snapshot().iter_records("inc-1")])

    def test_hunter_receives_only_one_bounded_call_in_every_mode(self):
        session = self.session(max_calls=4)
        modes = ["fixed-rag", "time-window-only", "active-query-first"]
        endpoints = [("search", session.tools, "search")]
        endpoints.extend((mode, retriever(mode, session, self.ids[:1]), "retrieve") for mode in modes)
        for mode, endpoint, method in endpoints:
            with self.subTest(mode=mode):
                self.assertEqual([name for name in dir(endpoint) if not name.startswith("__")], [method])
                call = getattr(endpoint, method)
                self.assertIsNone(getattr(call, "__self__", None))
                self.assertEqual(list(signature(call).parameters), ["query"])
                with self.assertRaises(TypeError):
                    call(QUERY, fixed_ids=self.ids)
                self.assertEqual(call(QUERY).status, Status.OK)
        self.assertEqual(session.tools.search(QUERY).status, Status.BUDGET)
        self.assertEqual([e.strategy for e in session.audit("episode-1", 1)], ["search", *modes, "search"])

    def test_wazuh_and_zeek_search_limits_sanitization_and_errors(self):
        session = self.session(max_calls=6)
        tools = session.tools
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
        trace = session.audit("episode-1", 1)
        self.assertEqual([entry.status for entry in trace], ["ok"] * 3 + ["invalid_request"] * 3 + ["budget_exhausted"])
        self.assertNotIn("private-log-text", str(trace))
        with self.assertRaisesRegex(ValueError, "trace-grep unverified"):
            session.iter_queries("episode-1", 1)
        with self.assertRaisesRegex(UnverifiedTraceError, "rollout binding mismatch"):
            session.audit("episode-1", 2)

    def test_fixed_rag_rechecks_all_pinned_ids_and_uses_the_same_budget(self):
        session = self.session(max_calls=3)
        with self.assertRaises(PermissionError):
            retriever("fixed-rag", session, [self.ids[0], "missing"])
        fixed = retriever("fixed-rag", session, self.ids[:2])
        query = replace(QUERY, code="network.flow", limit=1)
        self.assertEqual(fixed.retrieve(query).observations[0].record_id, self.ids[0])
        active = retriever("active-query-first", session)
        self.assertEqual(active.retrieve(query).observations[0].record_id, self.ids[-1])
        # The second pinned record must be checked even though the limit is one.
        with self.store.db:
            self.store.db.execute("UPDATE records SET payload=? WHERE id=?", (b"corrupt", self.ids[1]))
        self.assertEqual(fixed.retrieve(query).status, Status.INTEGRITY)
        self.assertEqual(fixed.retrieve(query).status, Status.BUDGET)
        trace = session.iter_queries("episode-1", 1)
        self.assertEqual([e.strategy for e in trace[:2]], ["fixed-rag", "active-query-first"])
        self.assertEqual(trace[2].result_ids, ())
        self.assertEqual(json.loads(trace[1].query), query.parameters())
        self.grant = None
        with self.assertRaises(PermissionError):
            session.iter_queries("episode-1", 1)

    def test_fixed_context_survives_competing_workers_and_restart_in_order(self):
        orders = [tuple(self.ids[:2]), tuple(reversed(self.ids[:2]))]

        def register(order):
            store = Store(self.path)
            try:
                session = HuntSession(store.reader(CONTEXT, read_grant), "fixed-hunt", "episode", 7)
                try:
                    result = retriever("fixed-rag", session, order).retrieve(QUERY)
                    return tuple(o.record_id for o in result.observations)
                except ValueError as error:
                    self.assertIn("differs from the registered order", str(error))
                    return None
                finally:
                    session.finish_worker()
            finally:
                store.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            attempts = list(pool.map(register, orders))
        self.assertEqual(attempts.count(None), 1)
        winner, = (order for order in attempts if order is not None)
        resumed = HuntSession(self.reader, "fixed-hunt", "episode", 7)
        self.assertEqual(tuple(o.record_id for o in retriever("fixed-rag", resumed).retrieve(QUERY).observations),
                         winner)
        with self.assertRaisesRegex(ValueError, "differs"):
            retriever("fixed-rag", resumed, [])
        self.assertEqual([entry.result_ids for entry in resumed.iter_queries("episode", 7)], [winner, winner])
        late = self.session()
        late.tools.search(QUERY)
        with self.assertRaisesRegex(ValueError, "before the first call"):
            retriever("fixed-rag", late, winner)

    def test_time_only_comparator_shares_window_order_and_budget_but_omits_code(self):
        snapshot = self.reader.snapshot()
        filtered = HuntSession(snapshot, "filtered", "paired", 1, max_calls=2)
        baseline = HuntSession(snapshot, "time-only", "paired", 1, max_calls=2)
        active = retriever("active-query-first", filtered)
        time_only = retriever("time-window-only", baseline)
        cue = replace(QUERY, code="process.start", limit=4)
        self.assertEqual([o.record_id for o in active.retrieve(cue).observations], self.ids[:1])
        self.assertEqual([o.record_id for o in time_only.retrieve(cue).observations], self.ids[::-1])
        no_answer = replace(cue, code="process.end", end=START + timedelta(seconds=3))
        self.assertEqual(active.retrieve(no_answer).observations, ())
        self.assertEqual([o.record_id for o in time_only.retrieve(no_answer).observations], self.ids[1::-1])
        self.assertEqual(time_only.retrieve(cue).status, Status.BUDGET)
        trace = baseline.iter_queries("paired", 1)
        self.assertEqual({entry.strategy for entry in trace}, {"time-window-only"})
        self.assertEqual(json.loads(trace[1].query), no_answer.parameters())  # Audit the complete submitted cue.

    def test_denial_at_release_and_corrupt_or_unavailable_backend_return_no_rows(self):
        calls = 0

        def revoke():
            nonlocal calls
            calls += 1
            return None if calls >= 5 else read_grant()

        self.reader._grant = revoke
        session = self.session()
        tools = session.tools
        result = tools.search(replace(QUERY, limit=1))
        self.assertEqual((result.status, result.observations), (Status.DENIED, ()))
        session.evidence._grant = read_grant
        with self.store.db:
            self.store.db.execute("UPDATE records SET payload=? WHERE id=?", (b"changed", self.ids[0]))
        self.assertEqual(tools.search(replace(QUERY, code="process.start")).status, Status.INTEGRITY)
        session.evidence._grant = lambda: (_ for _ in ()).throw(TimeoutError())
        self.assertEqual(tools.search(QUERY).status, Status.TIMEOUT)
        self.store.close()
        self.assertEqual(tools.search(QUERY).status, Status.UNAVAILABLE)

    def test_parallel_workers_and_restarts_cannot_reset_the_hunt_budget(self):
        coordinator = self.session(max_calls=2)

        def call(_):
            store = Store(self.path)
            try:
                session = HuntSession(store.reader(CONTEXT, read_grant), "hunt-1", "episode-1", 1, max_calls=2)
                result = retriever("active-query-first", session).retrieve(QUERY)
                session.finish_worker()
                return result.status
            finally:
                store.close()

        with ThreadPoolExecutor(max_workers=4) as pool:
            statuses = list(pool.map(call, range(8)))
        self.assertEqual(statuses.count(Status.OK), 2)
        self.assertEqual(statuses.count(Status.BUDGET), 6)
        with self.assertRaises(PermissionError):
            self.session(max_calls=50)
        self.assertEqual(len(coordinator.iter_queries("episode-1", 1)), 8)


if __name__ == "__main__":
    unittest.main()
