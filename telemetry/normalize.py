"""Map registered collector formats to the closed TELEMETRY-v1 vocabulary."""

from __future__ import annotations

import json
import math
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

    def __post_init__(self):
        if not all(ID.is_valid(x) for x in (self.org, self.incident, self.collector)):
            raise ValueError("missing collector registration")
        if not INDEX.is_valid(self.index) or self.adapter not in ("opensearch", "cloudtrail", "zeek"):
            raise ValueError("invalid source registration")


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


def _wazuh(data: dict) -> tuple[str, str, datetime]:
    if "win" in data:
        system = data["win"]["system"]
        if system["providerName"].lower() != "microsoft-windows-sysmon":
            raise ValueError("unsupported Windows provider")
        code = {"1": "process.start", "3": "network.connect", "5": "process.end"}[str(system["eventID"])]
        # Sysmon's SystemTime, unlike a display clock, carries a UTC offset.
        return "sysmon", code, parse_time(system["systemTime"])
    audit = data["audit"]
    if audit["type"] == "USER_AUTH":
        code = {"failed": "auth.login_failed", "success": "auth.login_success"}[audit["res"]]
    elif audit["type"] == "EXECVE":
        code = "process.exec"
    else:
        raise ValueError("unsupported audit type")
    # Linux audit's audit(epoch:serial) ID carries the source event time.
    seconds, serial = audit["id"].split(":")
    if not serial.isdecimal():
        raise ValueError("invalid audit serial")
    return "auditd", code, datetime.fromtimestamp(float(seconds), UTC)


def _cloudtrail(record: dict) -> tuple[str, str, datetime]:
    if record["eventType"] != "AwsApiCall" or not all(
        isinstance(record[key], str) and record[key].strip() for key in ("eventSource", "eventName")
    ):
        raise ValueError("unsupported cloud record")
    flag = record.get("readOnly")
    if flag is not None and type(flag) is not bool:
        raise ValueError("invalid CloudTrail readOnly flag")
    code = {True: "cloud.api_read", False: "cloud.api_write", None: "cloud.api_call"}[flag]
    return "cloudtrail", code, parse_time(record["eventTime"])


def normalize(source: Source, native_id: str, raw: bytes) -> Normalized:
    """The native locator is supplied independently by the registered collector."""
    if not ID.is_valid(native_id) or not isinstance(raw, bytes):
        raise ValueError("collector must supply a native event ID and exact bytes")
    try:
        doc = json.loads(raw)
        duration = None
        if source.adapter == "opensearch":
            if (doc["_index"], doc["_id"]) != (source.index, native_id):
                raise ValueError("OpenSearch hit disagrees with its collector locator")
            family, code, at = _wazuh(doc["_source"]["data"])
        elif source.adapter == "cloudtrail":
            if doc["eventID"] != native_id:
                raise ValueError("CloudTrail locator mismatch")
            family, code, at = _cloudtrail(doc)
        else:
            if doc["uid"] != native_id or doc.get("_path", "conn") != "conn":
                raise ValueError("Zeek conn locator mismatch")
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
