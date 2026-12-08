"""Reference projection of one authorized EVIDENCE-v1 snapshot into evaluator rows."""

import base64
import hashlib
import json
from pathlib import Path
from typing import NamedTuple

from jsonschema import Draft202012Validator


SCHEMA_PATH = Path(__file__).with_name("contract.schema.json")
SCHEMA = Draft202012Validator(json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))
CONTEXT = SCHEMA.evolve(schema={"$ref": "#/$defs/securityContext"})
READ_GRANT = SCHEMA.evolve(schema={"$ref": "#/$defs/readGrant"})
LAYERS = ("raw", "normalized", "summary")


class Record(NamedTuple):
    source_index: str
    event_id: str
    layer: str
    parent_id: str | None
    sha256: str
    payload: bytes | None


def verified_records(snapshot):
    """Resolve handles within one snapshot; identical retained parents can recur."""
    SCHEMA.validate(snapshot)
    records = {}
    raw_ids = {}
    for event in snapshot["events"]:
        locator = (event["source_index"], event["event_id"])
        raw_id = event["raw"]["record_id"]
        if raw_ids.setdefault(locator, raw_id) != raw_id:
            raise ValueError("conflicting raw event")
        parent = None
        for layer in LAYERS:
            item = event[layer]
            if "utf8" in item:
                payload = item["utf8"].encode("utf-8")
            else:
                payload = base64.b64decode(item["base64"], validate=True)
            if hashlib.sha256(payload).hexdigest() != item["sha256"]:
                raise ValueError("record digest mismatch")
            record = Record(*locator, layer, parent, item["sha256"], payload)
            handle = item["record_id"]
            if records.setdefault(handle, record) != record:
                raise ValueError("record handle rebound")
            parent = handle
    return records


def authorized_scope(snapshot, read_grant, request):
    """Return the permitted request scope, or None if its authority is missing."""
    if not READ_GRANT.is_valid(read_grant) or not CONTEXT.is_valid(request):
        return None
    granted = read_grant["context"]
    if any(request[key] != granted[key] for key in ("org_id", "user_id", "role", "incident_id")):
        return None
    if any(request[key] != snapshot.get(key) for key in ("org_id", "incident_id")):
        return None
    scope = set(request["data_scope"])
    return scope if scope.issubset(granted["data_scope"]) else None


def evaluator_event_id(org_id: str, incident_id: str, source_index: str, event_id: str) -> str:
    """Stable evaluator key for a native locator, independent of other events in a run."""
    digest = hashlib.sha256()
    for field in (org_id, incident_id, source_index, event_id):
        encoded = field.encode("utf-8")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    return "evt-v1-" + digest.hexdigest()


def export_evidence(snapshot, read_grant, request):
    """Freeze a store-selected, citable snapshot; return all its rows or none."""
    scope = authorized_scope(snapshot, read_grant, request)
    if scope is None or read_grant["operation"] != "evidence.read":
        raise PermissionError("evidence export denied")
    if any(event["source_index"] not in scope for event in snapshot["events"]):
        raise PermissionError("evidence export denied")

    rows = []
    locators = {}
    for handle, record in sorted(verified_records(snapshot).items()):
        locator = (record.source_index, record.event_id)
        export_id = evaluator_event_id(snapshot["org_id"], snapshot["incident_id"], *locator)
        if locators.setdefault(export_id, locator) != locator:
            raise ValueError("conflicting evaluator event ID")
        rows.append({"record_id": handle, "event_id": export_id, "sha256": record.sha256})
    return rows
