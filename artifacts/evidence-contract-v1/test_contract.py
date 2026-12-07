"""Executable examples for EVIDENCE-v1. All inputs are local synthetic fixtures."""

import base64
import hashlib
import json
import unittest
from copy import deepcopy
from pathlib import Path
from typing import NamedTuple

from jsonschema import Draft202012Validator, ValidationError


HERE = Path(__file__).resolve().parent
SCHEMA = Draft202012Validator(json.loads((HERE / "contract.schema.json").read_text(encoding="utf-8")))
EXAMPLE = json.loads((HERE / "example.json").read_text(encoding="utf-8"))
CONTEXT = SCHEMA.evolve(schema={"$ref": "#/$defs/securityContext"})
READ_GRANT = SCHEMA.evolve(schema={"$ref": "#/$defs/readGrant"})
CITATION = SCHEMA.evolve(schema={"$ref": "#/$defs/citation"})
MODEL_MESSAGE = SCHEMA.evolve(schema={"$ref": "#/$defs/modelMessage"})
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


def resolve(snapshot, read_grant, request, citations):
    """Check the whole finding against an independently authenticated read grant."""
    if not READ_GRANT.is_valid(read_grant) or not CONTEXT.is_valid(request):
        return None
    granted = read_grant["context"]
    if any(request[key] != granted[key] for key in ("org_id", "user_id", "role", "incident_id")):
        return None
    if any(request[key] != snapshot[key] for key in ("org_id", "incident_id")):
        return None
    scope = set(request["data_scope"])
    if not scope.issubset(granted["data_scope"]) or not citations:
        return None
    try:
        records = verified_records(snapshot)
    except (ValueError, ValidationError):
        return None
    result = []
    for citation in citations:
        if not CITATION.is_valid(citation):
            return None
        record = records.get(citation["record_id"])
        if record is None or record.source_index not in scope:
            return None
        if (record.source_index, record.event_id) != (citation["source_index"], citation["event_id"]):
            return None
        if read_grant["operation"] == "evidence.inspect_raw" and record.layer != "raw":
            return None
        if read_grant["operation"] == "evidence.read" and record.layer == "raw":
            record = record._replace(payload=None)
        result.append(record)
    return result


def model_view(kind, snapshot, grant, request, citation, registry):
    """Rebuild one observation from evidence, regardless of which channel requested it."""
    records = resolve(snapshot, grant, request, [citation])
    if records is None or records[0].layer != "normalized":
        raise ValueError("no authorized observation")
    if any(registry[key] != snapshot[key] for key in ("org_id", "incident_id")):
        raise ValueError("wrong registry partition")
    fields = json.loads(records[0].payload)
    if fields["code"] not in registry["codes"]:
        raise ValueError("unregistered observation")
    observation = {"record_id": citation["record_id"], "code": fields["code"]}
    if "subject_token" in fields:
        if fields["subject_token"] not in registry["subject_tokens"]:
            raise ValueError("unissued subject token")
        observation["subject_token"] = fields["subject_token"]
    message = {"kind": kind, "observations": [observation]}
    MODEL_MESSAGE.validate(message)
    return message


class EvidenceContractTest(unittest.TestCase):
    def setUp(self):
        self.snapshot = deepcopy(EXAMPLE["snapshot"])
        self.citation = self.snapshot["findings"][0]["citations"][0]
        self.grant = EXAMPLE["read_grants"]["analyst_a"]
        self.request = EXAMPLE["request"]

    def test_analyst_can_trace_finding_to_raw_source(self):
        Draft202012Validator.check_schema(SCHEMA.schema)
        records = verified_records(self.snapshot)
        finding = self.snapshot["findings"][0]
        resolved = resolve(self.snapshot, self.grant, self.request, finding["citations"])
        self.assertEqual(resolved, [records["r-a002"]])
        cited = resolved[0]
        self.assertEqual((cited.source_index, cited.event_id), ("lab-auth-0001", "evt-0042"))
        self.assertEqual(records[cited.parent_id].layer, "raw")
        self.assertEqual(records["r-a003"].parent_id, self.citation["record_id"])

    def test_all_layers_and_a_nonempty_citation_are_required(self):
        for layer in LAYERS:
            with self.subTest(layer=layer):
                snapshot = deepcopy(self.snapshot)
                del snapshot["events"][0][layer]
                self.assertFalse(SCHEMA.is_valid(snapshot))
        self.snapshot["findings"][0]["citations"] = []
        self.assertFalse(SCHEMA.is_valid(self.snapshot))

    def test_retain_exact_bytes_and_reject_rebinding(self):
        raw = self.snapshot["events"][0]["raw"]
        original = raw.pop("utf8").encode()
        raw["base64"] = base64.b64encode(original).decode("ascii")
        self.snapshot["events"].append(deepcopy(self.snapshot["events"][0]))
        self.assertEqual(verified_records(self.snapshot)[raw["record_id"]].payload, original)
        raw["base64"] = base64.b64encode(original + b"\n").decode("ascii")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            verified_records(self.snapshot)
        self.assertIsNone(resolve(self.snapshot, self.grant, self.request, [self.citation]))
        raw["base64"] = "?"
        with self.assertRaises(ValueError):
            verified_records(self.snapshot)
        raw["base64"] = base64.b64encode(original).decode("ascii")
        self.snapshot["events"][1]["source_index"] = "other-index"
        with self.assertRaisesRegex(ValueError, "handle rebound"):
            verified_records(self.snapshot)

    def test_other_tenant_cannot_use_or_impersonate_an_authorized_reader(self):
        other_grant = EXAMPLE["read_grants"]["analyst_b"]
        for request in (other_grant["context"], self.request):
            self.assertIsNone(resolve(self.snapshot, other_grant, request, [self.citation]))

    def test_raw_bytes_require_a_separate_purpose_bound_grant(self):
        raw = self.snapshot["events"][0]["raw"]
        citations = [self.citation | {"record_id": raw["record_id"]}]
        metadata, = resolve(self.snapshot, self.grant, self.request, citations)
        self.assertEqual(metadata.sha256, raw["sha256"])
        self.assertIsNone(metadata.payload)
        inspection = EXAMPLE["read_grants"]["raw_inspection_a"]
        original, = resolve(self.snapshot, inspection, self.request, citations)
        self.assertEqual(original.payload, raw["utf8"].encode())
        self.assertIsNone(resolve(self.snapshot, inspection | {"purpose": ""}, self.request, citations))

    def test_deny_missing_or_mismatched_context_and_scope(self):
        self.assertIsNone(resolve(self.snapshot, None, self.request, [self.citation]))
        for key in self.request:
            with self.subTest(missing=key):
                request = self.request.copy()
                del request[key]
                self.assertIsNone(resolve(self.snapshot, self.grant, request, [self.citation]))
        for change in (
            {"user_id": "other"}, {"role": "other"}, {"incident_id": "other"},
            {"data_scope": []}, {"data_scope": ["*"]}, {"data_scope": ["lab-network-0001"]},
            {"data_scope": ["lab-auth-0001", "ungranted"]},
        ):
            with self.subTest(change=change):
                self.assertIsNone(resolve(self.snapshot, self.grant, self.request | change, [self.citation]))

    def test_neither_a_handle_nor_a_claimed_source_is_sufficient(self):
        full_scope = self.grant["context"]
        for change in (
            {"event_id": "other"}, {"source_index": "lab-network-0001"}, {"record_id": "unknown"},
        ):
            with self.subTest(change=change):
                self.assertIsNone(resolve(self.snapshot, self.grant, full_scope, [self.citation | change]))

    def test_multi_source_finding_is_released_in_full_or_not_at_all(self):
        other = deepcopy(self.snapshot["events"][0])
        other["event_id"] = "evt-0043"
        other["source_index"] = "lab-network-0001"
        for layer in LAYERS:
            other[layer]["record_id"] += "-other"
        self.snapshot["events"].append(other)
        other_citation = {
            "event_id": other["event_id"], "source_index": other["source_index"],
            "record_id": other["normalized"]["record_id"],
        }
        citations = [self.citation, other_citation]
        self.assertIsNone(resolve(self.snapshot, self.grant, self.request, citations))
        both = resolve(self.snapshot, self.grant, self.grant["context"], citations)
        self.assertEqual([record.source_index for record in both], ["lab-auth-0001", "lab-network-0001"])

    def test_both_channels_rebuild_only_the_registered_fields(self):
        registry = EXAMPLE["projection_registry"]
        fields = json.loads(self.snapshot["events"][0]["normalized"]["utf8"])
        for kind in ("tool_result", "agent_handoff"):
            with self.subTest(kind=kind):
                view = model_view(kind, self.snapshot, self.grant, self.request, self.citation, registry)
                self.assertEqual(view, EXAMPLE["model_view"] | {"kind": kind})
                view["observations"][0]["note"] = fields["note"]
                self.assertFalse(MODEL_MESSAGE.is_valid(view))
        for change in ({"codes": []}, {"subject_tokens": []}, {"incident_id": "other"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                model_view("agent_handoff", self.snapshot, self.grant, self.request,
                           self.citation, registry | change)
        for layer in ("raw", "summary"):
            citation = self.citation | {"record_id": self.snapshot["events"][0][layer]["record_id"]}
            with self.subTest(layer=layer), self.assertRaisesRegex(ValueError, "no authorized observation"):
                model_view("tool_result", self.snapshot, self.grant, self.request, citation, registry)


if __name__ == "__main__":
    unittest.main()
