"""Collector writes and grant-bound reads of an append-only SQLite evidence store."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime
from typing import Callable

from .normalize import CODES, ID, UTC, Normalized, Source, encode, evidence, normalize, parse_time, utc_text


def now() -> str:
    return utc_text(datetime.now(UTC))


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def handle(locator, layer, parent, checksum):
    # A changed raw delivery must collide with (and be compared to) the original.
    binding = [*locator, layer, parent, None if layer == "raw" else checksum]
    return "r-" + digest(encode(binding))


@dataclass(frozen=True)
class Observation:
    record_id: str
    code: str


@dataclass(frozen=True)
class EvidenceRecord:
    record_id: str
    event_id: str  # evaluator key; the protected citation uses the native ID
    sha256: str
    timestamp: datetime | None
    host: None = None


class Store:
    """Trusted host object. Give the hunter the read tool, never this connection."""

    def __init__(self, path):
        self.db = sqlite3.connect(path, timeout=2)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS records (
                org TEXT NOT NULL, incident TEXT NOT NULL, source TEXT NOT NULL, native TEXT NOT NULL,
                layer TEXT NOT NULL CHECK(layer IN ('raw','normalized','summary')),
                id TEXT PRIMARY KEY, parent TEXT REFERENCES records(id), payload BLOB NOT NULL,
                sha TEXT NOT NULL, writer TEXT NOT NULL, recorded TEXT NOT NULL, at TEXT, code TEXT
            );
            CREATE INDEX IF NOT EXISTS records_locator ON records(org,incident,source,native);
            CREATE INDEX IF NOT EXISTS records_search ON records(org,incident,source,layer,at);
            CREATE INDEX IF NOT EXISTS records_parent ON records(parent);
            CREATE TABLE IF NOT EXISTS findings (
                org TEXT, incident TEXT, id TEXT, document BLOB NOT NULL, writer TEXT NOT NULL,
                recorded TEXT NOT NULL, PRIMARY KEY(org,incident,id)
            );
            CREATE TABLE IF NOT EXISTS hunts (
                id TEXT PRIMARY KEY, binding BLOB NOT NULL, used INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS calls (
                seq INTEGER PRIMARY KEY, hunt TEXT NOT NULL REFERENCES hunts(id),
                strategy TEXT NOT NULL, query TEXT NOT NULL, status TEXT NOT NULL,
                ids TEXT NOT NULL DEFAULT '[]', recorded TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS calls_hunt ON calls(hunt,seq);
            CREATE TABLE IF NOT EXISTS raw_inspections (
                recorded TEXT, org TEXT, incident TEXT, principal TEXT, role TEXT,
                record_id TEXT, purpose TEXT, decision TEXT
            );
        """)

    def close(self):
        self.db.close()

    def _append(self, locator, layer, parent, payload, writer, at=None, code=None):
        sha = digest(payload)
        record_id = handle(locator, layer, parent, sha)
        inserted = self.db.execute("""
            INSERT INTO records VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(id) DO NOTHING
        """, (*locator, layer, record_id, parent, payload, sha, writer, now(), at, code))
        if not inserted.rowcount:
            prior = self.db.execute("""
                SELECT org,incident,source,native,layer,parent,payload,sha,at,code FROM records WHERE id=?
            """, (record_id,)).fetchone()
            if tuple(prior) != (*locator, layer, parent, payload, sha, at, code):
                raise ValueError("conflicting evidence delivery")
        return record_id

    def ingest(self, source: Source, native: str, raw: bytes) -> str:
        if not ID.is_valid(native) or not isinstance(raw, bytes):
            raise ValueError("collector must supply a native event ID and exact bytes")
        locator = (source.org, source.incident, source.index, native)
        with self.db:
            raw_id = self._append(locator, "raw", None, raw, source.collector)
        # If decoding fails (or the process stops), raw custody survives; retry is safe.
        event = normalize(source, native, raw)
        writer = f"TELEMETRY-v1/{source.adapter}"
        with self.db:
            norm_id = self._append(locator, "normalized", raw_id, event.bytes(), writer,
                                   event.timestamp, event.code)
            self._append(locator, "summary", norm_id, encode({"observation": event.code}), writer)
        return norm_id

    def append_summary(self, source: Source, native: str, normalized_id: str, text: str) -> str:
        """A trusted derived writer may append a claim, never replace a parent."""
        locator = (source.org, source.incident, source.index, native)
        if not isinstance(text, str) or not text.strip():
            raise ValueError("empty summary")
        with self.db:
            row = self.db.execute("""
                SELECT 1 FROM records WHERE org=? AND incident=? AND source=? AND native=?
                AND layer='normalized' AND id=?
            """, (*locator, normalized_id)).fetchone()
            if row is None:
                raise PermissionError("unresolved evidence")
            return self._append(locator, "summary", normalized_id, text.encode(), source.collector)

    def reader(self, request: dict, current_grant: Callable[[], dict]) -> Reader:
        return Reader(self, request, current_grant)

    def inspect_raw(self, request: dict, current_grant: Callable[[], dict], citation: dict) -> bytes:
        """Restricted human channel. Audit must commit before releasing bytes."""
        request = deepcopy(request)
        purpose = record_id = None
        principal = {}
        decision = "denied"
        try:
            grant = deepcopy(current_grant())
            if evidence.READ_GRANT.is_valid(grant):
                principal = grant["context"]
            scope = evidence.authorized_scope(request, grant, request)
            if scope is None or grant["operation"] != "evidence.inspect_raw":
                raise PermissionError("evidence denied")
            purpose = grant["purpose"]
            schema = evidence.SCHEMA.evolve(schema={"$ref": "#/$defs/citation"})
            if not schema.is_valid(citation) or citation["source_index"] not in scope:
                raise PermissionError("evidence denied")
            locator = (request["org_id"], request["incident_id"], citation["source_index"], citation["event_id"])
            record_id = handle(locator, "raw", None, None)
            if citation["record_id"] != record_id:
                raise PermissionError("evidence denied")
            row = self.db.execute("""
                SELECT payload,sha FROM records WHERE org=? AND incident=? AND source=? AND native=?
                AND id=? AND layer='raw'
            """, (*locator, record_id)).fetchone()
            if row is None or digest(row["payload"]) != row["sha"] or current_grant() != grant:
                raise PermissionError("evidence denied")
            decision = "allowed"
            return row["payload"]
        finally:
            with self.db:
                self.db.execute("INSERT INTO raw_inspections VALUES (?,?,?,?,?,?,?,?)",
                                (now(), principal.get("org_id"), principal.get("incident_id"),
                                 principal.get("user_id"), principal.get("role"), record_id, purpose, decision))

    def save_finding(self, reader: Reader, writer_grant: Callable[[], dict], finding_id: str,
                     text: str, handles: list[str]) -> dict:
        """A host-side claim writer must have both append authority and citation access."""
        request = reader._request

        def check_writer():
            reader._scope()
            grant = writer_grant()
            ctx = grant.get("context") if isinstance(grant, dict) else None
            if (reader._db is not self.db or not evidence.CONTEXT.is_valid(ctx)
                    or grant.get("operation") != "finding.append"
                    or any(ctx[k] != request[k] for k in ("org_id", "incident_id", "user_id", "role"))
                    or not set(request["data_scope"]).issubset(ctx["data_scope"])):
                raise PermissionError("finding append denied")

        check_writer()
        citations = [reader._citation(record_id) for record_id in handles]
        finding = {"finding_id": finding_id, "text": text, "citations": citations}
        evidence.SCHEMA.evolve(schema={"$ref": "#/$defs/finding"}).validate(finding)
        key = (request["org_id"], request["incident_id"], finding_id)
        with self.db:
            check_writer()
            cursor = self.db.execute("""
                INSERT INTO findings VALUES (?,?,?,?,?,?) ON CONFLICT(org,incident,id) DO NOTHING
            """, (*key, encode(finding), request["user_id"], now()))
            if not cursor.rowcount and reader.finding(finding_id) != finding:
                raise ValueError("conflicting finding")
        return finding


class Reader:
    def __init__(self, store: Store, request: dict, current_grant: Callable[[], dict]):
        self._db = store.db
        self._request = deepcopy(request)
        self._grant = current_grant

    def _scope(self):
        grant = self._grant()
        scope = evidence.authorized_scope(self._request, grant, self._request)
        if scope is None or grant["operation"] != "evidence.read":
            raise PermissionError("evidence denied")
        return sorted(scope)

    def _selection(self):
        indices = self._scope()
        marks = ",".join("?" for _ in indices)
        return f"org=? AND incident=? AND source IN ({marks})", (
            self._request["org_id"], self._request["incident_id"], *indices,
        )

    def _verified(self, record_id: str):
        """Verify each parent in the same authorized locator before exposing a leaf."""
        where, args = self._selection()
        chain = []
        leaf_locator = expected = None
        current = record_id
        while current is not None:
            row = self._db.execute(f"SELECT * FROM records WHERE {where} AND id=?", (*args, current)).fetchone()
            if row is None or len(chain) >= len(evidence.LAYERS):
                raise PermissionError("unresolved evidence")
            locator = tuple(row[key] for key in ("org", "incident", "source", "native"))
            if not chain:
                leaf_locator = locator
            elif locator != leaf_locator or row["layer"] != expected:
                raise ValueError("invalid evidence parent")
            sha = digest(row["payload"])
            if row["sha"] != sha or handle(locator, row["layer"], row["parent"], sha) != row["id"]:
                raise ValueError("evidence integrity check failed")
            if row["layer"] == "normalized":
                event = Normalized(**json.loads(row["payload"]))
                if ((event.source_index, event.event_id, event.timestamp, event.code)
                        != (row["source"], row["native"], row["at"], row["code"])
                        or event.schema_version != "TELEMETRY-v1" or event.code not in CODES[event.family]):
                    raise ValueError("invalid normalized evidence")
            expected = {"summary": "normalized", "normalized": "raw", "raw": None}[row["layer"]]
            if (row["parent"] is None) != (expected is None):
                raise ValueError("incomplete evidence")
            chain.append(row)
            current = row["parent"]
        if not chain:
            raise PermissionError("unresolved evidence")
        if chain[0]["layer"] == "raw" and not self._db.execute(
            "SELECT 1 FROM records WHERE parent=? AND layer='normalized'", (record_id,)
        ).fetchone():
            raise PermissionError("unresolved evidence")
        return chain

    def observations(self, ids) -> tuple[Observation, ...]:
        observations = []
        for record_id in ids:
            row = self._verified(record_id)[0]
            if row["layer"] != "normalized":
                raise PermissionError("unresolved observation")
            observations.append(Observation(record_id, row["code"]))
        self._scope()
        return tuple(observations)

    def _search_ids(self, start: str, end: str, code: str | None, limit: int):
        where, args = self._selection()
        if code is not None:
            where += " AND code=?"
            args += (code,)
        return [r[0] for r in self._db.execute(f"""
            SELECT id FROM records WHERE {where} AND layer='normalized' AND at>=? AND at<?
            ORDER BY at DESC,id LIMIT ?
        """, (*args, start, end, limit))]

    def _check_incident(self, incident_id):
        self._scope()
        if incident_id != self._request["incident_id"]:
            raise PermissionError("evidence denied")

    def iter_records(self, incident_id: str) -> list[EvidenceRecord]:
        self._check_incident(incident_id)
        where, args = self._selection()
        ids = self._db.execute(f"""
            SELECT id FROM records r WHERE {where} AND
            (layer!='raw' OR EXISTS (SELECT 1 FROM records n WHERE n.parent=r.id)) ORDER BY id
        """, args)
        result = []
        for (record_id,) in ids:
            chain = self._verified(record_id)
            leaf = chain[0]
            key = evidence.evaluator_event_id(leaf["org"], leaf["incident"], leaf["source"], leaf["native"])
            at = next((row["at"] for row in chain if row["layer"] == "normalized"), None)
            if at is None:  # the raw handle has a completed normalized child
                child_id = self._db.execute(
                    "SELECT id FROM records WHERE parent=? ORDER BY id LIMIT 1", (record_id,)
                ).fetchone()[0]
                at = self._verified(child_id)[0]["at"]
            result.append(EvidenceRecord(record_id, key, leaf["sha"], parse_time(at)))
        self._scope()
        return result

    def chain_of_custody(self, incident_id: str) -> list[dict]:
        self._check_incident(incident_id)
        where, args = self._selection()
        rows = self._db.execute(f"""
            SELECT id AS record_id,source AS source_index,native AS event_id,layer,parent AS parent_id,
                   writer,recorded,sha AS sha256 FROM records WHERE {where} ORDER BY rowid
        """, args)
        result = [dict(row) for row in rows]
        self._scope()
        return result

    def _citation(self, record_id):
        row = self._verified(record_id)[0]
        return {"record_id": record_id, "source_index": row["source"], "event_id": row["native"]}

    def finding(self, finding_id: str) -> dict:
        self._scope()
        row = self._db.execute("SELECT document FROM findings WHERE org=? AND incident=? AND id=?",
                               (self._request["org_id"], self._request["incident_id"], finding_id)).fetchone()
        if row is None:
            raise PermissionError("unresolved evidence")
        finding = json.loads(row[0])
        evidence.SCHEMA.evolve(schema={"$ref": "#/$defs/finding"}).validate(finding)
        for citation in finding["citations"]:
            if self._citation(citation["record_id"]) != citation:
                raise PermissionError("unresolved evidence")
        self._scope()
        return finding
