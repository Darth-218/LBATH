"""Map registered collector formats to the closed TELEMETRY-v1 vocabulary."""

from __future__ import annotations

import json
import math
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from importlib import import_module
from pathlib import Path

# The EVIDENCE-v1 directory is a versioned artifact, not a Python identifier.
evidence = import_module("artifacts.evidence-contract-v1.evidence_export")
INDEX = evidence.SCHEMA.evolve(schema={"$ref": "#/$defs/sourceIndex"})
ID = evidence.SCHEMA.evolve(schema={"$ref": "#/$defs/id"})

SCHEMA = json.loads(Path(__file__).with_name("normalized.schema.json").read_text(encoding="utf-8"))
CODES = {}
for variant in SCHEMA["oneOf"]:
    fields = variant["properties"]
    CODES[fields["family"]["const"]] = frozenset(fields["code"]["enum"])
OBSERVATIONS = frozenset.union(*CODES.values())
UTC = timezone.utc
AUDIT_HEADER = re.compile(r"^type=([A-Z_]+)\s+msg=audit\(([0-9]+(?:\.[0-9]+)?):([0-9]+)\):")
SEARCH_FIELDS = {"_score", "sort", "highlight", "fields", "matched_queries", "_explanation", "inner_hits"}


def encode(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def utc_text(at: datetime) -> str:
    if not isinstance(at, datetime) or at.utcoffset() is None:
        raise ValueError("event time must have an offset")
    return at.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def parse_time(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


@dataclass(frozen=True)
class Source:
    """Constructed by the collector host, never from a model or log envelope."""

    org: str
    incident: str
    index: str
    adapter: str
    collector: str
    management_only: bool = False

    def __post_init__(self):
        if not all(ID.is_valid(x) for x in (self.org, self.incident, self.collector)):
            raise ValueError("missing collector registration")
        if not INDEX.is_valid(self.index) or self.adapter not in ("opensearch", "cloudtrail", "zeek"):
            raise ValueError("invalid source registration")
        if type(self.management_only) is not bool or (self.management_only and self.adapter != "cloudtrail"):
            raise ValueError("management-only registration applies to CloudTrail")


@dataclass(frozen=True)
class Normalized:
    source_index: str
    event_id: str
    family: str
    code: str
    timestamp: str
    duration_seconds: float | None = None
    schema_version: str = "TELEMETRY-v1"

    def bytes(self) -> bytes:
        return encode(asdict(self))


def _unique_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON field in collector record")
    return obj


def same_indexed_document(source: Source, native_id: str, first: bytes, repeat: bytes) -> bool:
    """Compare complete hits without search decorations. The stored bytes never change."""
    def number(token):
        # Keep exact JSON numbers distinct from booleans, strings and JSON arrays.
        return ("number", token)

    def identity(raw):
        hit = json.loads(raw, object_pairs_hook=_unique_fields, parse_float=number, parse_int=number)
        if not isinstance(hit, dict) or not isinstance(hit.get("_source"), dict):
            raise ValueError("missing indexed document")
        if (hit.get("_index"), hit.get("_id")) != (source.index, native_id):
            raise ValueError("locator mismatch")
        return {key: value for key, value in hit.items() if key not in SEARCH_FIELDS}

    try:
        return identity(first) == identity(repeat)
    except (ValueError, RecursionError):
        return False


def _audit_time(audit: dict, full_log: str) -> datetime:
    # Wazuh 4.12 decodes only the serial. Event time is in the kernel header.
    audit_id = str(audit["id"])
    header = AUDIT_HEADER.match(full_log)
    if header:
        kind, seconds, serial = header.groups()
        if kind != audit["type"] or audit_id not in (serial, f"{seconds}:{serial}"):
            raise ValueError("kernel header disagrees with decoded audit metadata")
    else:
        # Earlier fixtures/adapters retained the complete epoch:serial as audit.id.
        if full_log or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?:[0-9]+", audit_id):
            raise ValueError("missing kernel event clock")
        seconds = audit_id.split(":")[0]
    whole, _, fraction = seconds.partition(".")
    return datetime.fromtimestamp(int(whole), UTC).replace(microsecond=int(fraction[:6].ljust(6, "0")))


def _wazuh(alert: dict) -> tuple[str, str, datetime]:
    data = alert["data"]
    if "win" in data:
        system = data["win"]["system"]
        if system["providerName"].lower() != "microsoft-windows-sysmon":
            raise ValueError("unsupported Windows provider")
        code = {"1": "process.start", "3": "network.connect", "5": "process.end"}[str(system["eventID"])]
        # Sysmon's SystemTime, unlike a display clock, carries a UTC offset.
        return "sysmon", code, parse_time(system["systemTime"])
    audit = data["audit"]
    full_log = alert.get("full_log", "")
    at = _audit_time(audit, full_log)
    if audit["type"] == "USER_AUTH":
        result = audit.get("res")
        if full_log:
            outcome = re.search(r"\sres=(failed|success)'?\s*\Z", full_log)
            if outcome:
                if result is not None and result != outcome[1]:
                    raise ValueError("conflicting authentication outcome")
                result = outcome[1]
        code = {"failed": "auth.login_failed", "success": "auth.login_success"}[result]
    elif audit["type"] == "EXECVE":
        code = "process.exec"
    elif audit["type"] == "SYSCALL" and isinstance(audit.get("execve"), dict):
        if not isinstance(audit["execve"].get("a0"), str) or not audit["execve"]["a0"]:
            raise ValueError("missing decoded EXECVE argument")
        code = "process.exec"
    else:
        raise ValueError("unsupported audit type")
    return "auditd", code, at


def _cloudtrail(record: dict, management_only: bool) -> tuple[str, str, datetime]:
    if "eventCategory" in record and record["eventCategory"] != "Management":
        raise ValueError("not a CloudTrail management event")
    if "managementEvent" in record and record["managementEvent"] is not True:
        raise ValueError("not a CloudTrail management event")
    if not management_only and "eventCategory" not in record and "managementEvent" not in record:
        raise ValueError("unclassified event in a mixed CloudTrail partition")
    if record["eventType"] != "AwsApiCall" or not all(
        isinstance(record[key], str) and record[key].strip() for key in ("eventSource", "eventName")
    ):
        raise ValueError("unsupported cloud record")
    flag = record.get("readOnly")
    if flag is not None and type(flag) is not bool:
        raise ValueError("invalid CloudTrail readOnly flag")
    code = {True: "cloud.api_read", False: "cloud.api_write", None: "cloud.api_call"}[flag]
    return "cloudtrail", code, parse_time(record["eventTime"])


def bound_document(source: Source, native_id: str, raw: bytes) -> dict:
    """Establish the source identity before bytes may enter an inspectable partition."""
    try:
        doc = json.loads(raw, object_pairs_hook=_unique_fields)
        if source.adapter == "opensearch":
            matches = (doc["_index"], doc["_id"]) == (source.index, native_id)
        elif source.adapter == "cloudtrail":
            matches = doc["eventID"] == native_id
        else:
            matches = doc["uid"] == native_id and doc.get("_path", "conn") == "conn"
    except (KeyError, TypeError, ValueError, RecursionError) as error:
        raise ValueError("unverified collector locator") from error
    if not matches:
        raise ValueError("collector locator mismatch")
    return doc


def normalize_bound(source: Source, native_id: str, doc: dict) -> Normalized:
    try:
        duration = None
        if source.adapter == "opensearch":
            family, code, at = _wazuh(doc["_source"])
        elif source.adapter == "cloudtrail":
            family, code, at = _cloudtrail(doc, source.management_only)
        else:
            if type(doc["ts"]) not in (int, float) or not isinstance(doc["proto"], str) or not doc["proto"]:
                raise ValueError("invalid Zeek connection")
            at = datetime.fromtimestamp(doc["ts"], UTC)
            family, code = "zeek", "network.flow"
            duration = doc.get("duration")
            if duration is not None and (type(duration) not in (int, float)
                                         or not math.isfinite(duration) or duration < 0):
                raise ValueError("invalid flow duration")
        return Normalized(source.index, native_id, family, code, utc_text(at), duration)
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError, OSError) as error:
        raise ValueError("unsupported or malformed telemetry; raw retained by collector") from error


def normalize(source: Source, native_id: str, raw: bytes) -> Normalized:
    if not ID.is_valid(native_id) or not isinstance(raw, bytes):
        raise ValueError("collector must supply a native event ID and exact bytes")
    return normalize_bound(source, native_id, bound_document(source, native_id, raw))


def event_window(anchor: datetime, duration_seconds: float | None, expansions: int = 0):
    """Event-time search only: 10 s for short events; widen on a linked observation."""
    utc_text(anchor)
    anchor = anchor.astimezone(UTC)
    if type(expansions) is not int or not 0 <= expansions <= 4:
        raise ValueError("at most four linked expansions")
    if duration_seconds is not None and (type(duration_seconds) not in (int, float)
                                         or not math.isfinite(duration_seconds) or duration_seconds < 0):
        raise ValueError("invalid duration")
    width = 10 if duration_seconds is not None and duration_seconds <= 5 else 60
    half = timedelta(seconds=min(width * 2 ** expansions, 600) / 2)
    return anchor - half, anchor + half
