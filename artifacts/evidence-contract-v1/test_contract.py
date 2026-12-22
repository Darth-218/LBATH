"""Executable examples for EVIDENCE-v1. All inputs are local synthetic fixtures."""

import base64
import hashlib
import json
import unittest
from copy import deepcopy
from pathlib import Path

from jsonschema import Draft202012Validator, ValidationError

from evidence_export import (
    LAYERS, SCHEMA, authorized_scope, evaluator_event_id, export_evidence, verified_records,
)


HERE = Path(__file__).resolve().parent
EXAMPLE = json.loads((HERE / "example.json").read_text(encoding="utf-8"))
CITATION = SCHEMA.evolve(schema={"$ref": "#/$defs/citation"})
MODEL_MESSAGE = SCHEMA.evolve(schema={"$ref": "#/$defs/modelMessage"})


def resolve(snapshot, read_grant, request, citations):
    """Check the whole finding against an independently authenticated read grant."""
    scope = authorized_scope(snapshot, read_grant, request)
    if scope is None or not citations:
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
        retry = deepcopy(self.snapshot["events"][0])
        self.snapshot["events"].append(retry)
        self.assertEqual(verified_records(self.snapshot)[raw["record_id"]].payload, original)
        raw["base64"] = base64.b64encode(original + b"\n").decode("ascii")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            verified_records(self.snapshot)
        self.assertIsNone(resolve(self.snapshot, self.grant, self.request, [self.citation]))
        raw["base64"] = "?"
        with self.assertRaises(ValueError):
            verified_records(self.snapshot)
        raw["base64"] = base64.b64encode(original).decode("ascii")
        retry["source_index"] = "other-index"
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
        for field in ("grant_version", "subject_kind", "channel"):
            missing = inspection.copy()
            del missing[field]
            with self.subTest(missing=field):
                self.assertIsNone(resolve(self.snapshot, missing, self.request, citations))
        for change in ({"subject_kind": "service"}, {"channel": "agent"}, {"grant_version": "unknown"}):
            with self.subTest(change=change):
                self.assertIsNone(resolve(self.snapshot, inspection | change, self.request, citations))
        old_grant = {k: inspection[k] for k in ("operation", "purpose", "context")}
        self.assertIsNone(resolve(self.snapshot, old_grant, self.request, citations))
        claimed = self.request | {"subject_kind": "human", "channel": "restricted_analyst"}
        self.assertIsNone(resolve(self.snapshot, old_grant, claimed, citations))

    def test_deny_missing_or_mismatched_context_and_scope(self):
        self.assertIsNone(resolve(self.snapshot, None, self.request, [self.citation]))
        for key in self.request:
            with self.subTest(missing=key):
                request = self.request.copy()
                del request[key]
                self.assertIsNone(resolve(self.snapshot, self.grant, request, [self.citation]))
        for change in (
            {"user_id": "other"}, {"role": "other"}, {"incident_id": "other"},
            {"data_scope": []}, {"data_scope": ["*"]}, {"data_scope": [".ds-lab-network-000001"]},
            {"data_scope": ["lab-auth-0001", "ungranted"]},
        ):
            with self.subTest(change=change):
                self.assertIsNone(resolve(self.snapshot, self.grant, self.request | change, [self.citation]))

    def test_neither_a_handle_nor_a_claimed_source_is_sufficient(self):
        full_scope = self.grant["context"]
        for change in (
            {"event_id": "other"}, {"source_index": ".ds-lab-network-000001"}, {"record_id": "unknown"},
        ):
            with self.subTest(change=change):
                self.assertIsNone(resolve(self.snapshot, self.grant, full_scope, [self.citation | change]))

    def test_multi_source_finding_is_released_in_full_or_not_at_all(self):
        other = self.snapshot["events"][1]
        other_citation = {
            "event_id": other["event_id"], "source_index": other["source_index"],
            "record_id": other["normalized"]["record_id"],
        }
        citations = [self.citation, other_citation]
        self.assertIsNone(resolve(self.snapshot, self.grant, self.request, citations))
        both = resolve(self.snapshot, self.grant, self.grant["context"], citations)
        self.assertEqual([record.source_index for record in both], ["lab-auth-0001", ".ds-lab-network-000001"])

    def test_concrete_backing_index_can_be_cited_only_with_an_exact_grant(self):
        network = self.snapshot["events"][1]
        citation = {
            "source_index": network["source_index"],
            "event_id": network["event_id"],
            "record_id": network["normalized"]["record_id"],
        }
        request = self.request | {"data_scope": [".ds-lab-network-000001"]}
        resolved = resolve(self.snapshot, self.grant, request, [citation])
        self.assertEqual(resolved[0].source_index, ".ds-lab-network-000001")
        narrow_grant = self.grant | {"context": self.request}
        self.assertIsNone(resolve(self.snapshot, narrow_grant, request, [citation]))
        for invalid in (".", "..", "../other", "lab/../other", "lab/../../other", "lab/./other",
                        "lab/.", "lab/..", "trail:../other", ".ds-lab-*", ".ds-lab-00000?", "lab-a,lab-b"):
            with self.subTest(index=invalid):
                self.assertFalse(CITATION.is_valid(citation | {"source_index": invalid}))
                bad_request = request | {"data_scope": [invalid]}
                bad_grant = self.grant | {"context": bad_request}
                self.assertIsNone(authorized_scope(self.snapshot, bad_grant, bad_request))
        for valid in ("lab/cloud.audit", "trail:region/partition", "lab..events", ".ds-lab-network-000001"):
            self.assertTrue(CITATION.is_valid(citation | {"source_index": valid}))

    def test_export_ids_follow_the_native_locator_not_the_batch(self):
        auth, network = self.snapshot["events"]
        self.assertEqual(auth["event_id"], network["event_id"])
        rows = export_evidence(self.snapshot, self.grant, self.grant["context"])
        self.assertEqual(len(rows), 6)
        by_handle = {row["record_id"]: row for row in rows}
        auth_key = by_handle["r-a002"]["event_id"]
        self.assertEqual(
            auth_key, "evt-v1-09f0566c35b4e84db833c68f1ed52f13e9613a2f1b3e93dfb529e9af738d884f"
        )
        self.assertNotEqual(auth_key, by_handle["r-n002"]["event_id"])
        for org, incident in (("org-b", "inc-01"), ("org-a", "inc-02")):
            self.assertNotEqual(auth_key, evaluator_event_id(org, incident, auth["source_index"], auth["event_id"]))
        for event in (auth, network):
            key = evaluator_event_id("org-a", "inc-01", event["source_index"], event["event_id"])
            for layer in LAYERS:
                record = event[layer]
                self.assertEqual(by_handle[record["record_id"]], {
                    "record_id": record["record_id"], "event_id": key, "sha256": record["sha256"],
                })
        self.snapshot["events"].reverse()
        self.assertEqual(export_evidence(self.snapshot, self.grant, self.grant["context"]), rows)
        single_source = self.snapshot | {"events": [auth]}
        self.assertEqual(
            export_evidence(single_source, self.grant, self.request),
            [by_handle[auth[layer]["record_id"]] for layer in LAYERS],
        )

    def test_export_retries_and_revisions_share_only_identical_records(self):
        auth = self.snapshot["events"][0]
        scope = self.grant["context"]
        original = export_evidence(self.snapshot, self.grant, scope)
        self.snapshot["events"].append(deepcopy(auth))
        self.assertEqual(export_evidence(self.snapshot, self.grant, scope), original)

        revision = deepcopy(auth)
        text = "Reviewed: one failed login."
        revision["summary"] = {
            "record_id": "r-a004", "utf8": text, "sha256": hashlib.sha256(text.encode()).hexdigest(),
        }
        self.snapshot["events"].append(revision)
        rows = export_evidence(self.snapshot, self.grant, scope)
        self.assertEqual(len(rows), len(original) + 1)
        self.assertEqual([row for row in rows if row["record_id"] != "r-a004"], original)
        by_handle = {row["record_id"]: row["event_id"] for row in rows}
        self.assertEqual(by_handle["r-a003"], by_handle["r-a004"])

        revision["summary"]["record_id"] = auth["summary"]["record_id"]
        with self.assertRaisesRegex(ValueError, "record handle rebound"):
            export_evidence(self.snapshot, self.grant, scope)

    def test_export_denies_an_out_of_scope_selection(self):
        with self.assertRaises(PermissionError):
            export_evidence(self.snapshot, self.grant, self.request)
        other = EXAMPLE["read_grants"]["analyst_b"]
        with self.assertRaises(PermissionError):
            export_evidence(self.snapshot, other, other["context"])
        inspection = EXAMPLE["read_grants"]["raw_inspection_a"]
        single_source = self.snapshot | {"events": self.snapshot["events"][:1]}
        with self.assertRaises(PermissionError):
            export_evidence(single_source, inspection, inspection["context"])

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
