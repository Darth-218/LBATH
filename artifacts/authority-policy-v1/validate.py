#!/usr/bin/env python3
"""Validate the AUTHORITY-v1 policy contract.

Checks the JSON Schema, validates the reference instance, asserts the
cross-field invariants the schema cannot express, and runs negative controls
for every enforced invariant. Exit status is non-zero on any failure.
"""

from __future__ import annotations

import copy
import json
import pathlib
import sys
from typing import Callable

from jsonschema import Draft202012Validator

HERE = pathlib.Path(__file__).resolve().parent
SCHEMA_PATH = HERE / "authority-policy.schema.json"
EXAMPLE_PATH = HERE / "example-policy.json"

CANONICAL_PROHIBITIONS = {
    "Unsandboxed autonomous SOAR execution",
    "Autonomous containment without explicit analyst approval",
    "Irreversible or destructive actions",
    "Disabling logging, EDR, audit, or network defenses",
    "Agent or model self-approval",
    "Model output or retrieved content as approval",
    "Standing or blanket approvals",
    "Out-of-scope or cross-tenant actions",
    "Arbitrary shell, HTTP, or raw database access",
    "Editing or deleting audit entries",
    "Silent policy change without a version bump",
}

CANONICAL_STAGE_WINDOWS = {
    "reconnaissance": (86400, 604800),
    "resource-development": (86400, 604800),
    "initial-access": (3600, 86400),
    "execution": (3600, 86400),
    "persistence": (86400, 604800),
    "privilege-escalation": (3600, 86400),
    "defense-evasion": (3600, 86400),
    "credential-access": (3600, 86400),
    "discovery": (86400, 604800),
    "lateral-movement": (3600, 86400),
    "collection": (86400, 604800),
    "command-and-control": (3600, 604800),
    "exfiltration": (3600, 604800),
    "impact": (3600, 86400),
}


def load() -> tuple[dict, dict]:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    example = json.loads(EXAMPLE_PATH.read_text(encoding="utf-8"))
    return schema, example


def semantic_errors(doc: dict) -> list[str]:
    """Return violations of the relations the JSON Schema cannot express."""
    errors: list[str] = []

    rows = doc["attack_stage_windows"]
    if len({row["tactic"] for row in rows}) != 14:
        errors.append("attack_stage_windows must name 14 unique tactics")
    seen = {row["tactic"] for row in rows}
    if seen != set(CANONICAL_STAGE_WINDOWS):
        errors.append("attack_stage_windows must name the 14 canonical v1 tactics")
    for row in rows:
        if row["default_window_seconds"] > row["max_window_seconds"]:
            errors.append(
                f"{row['tactic']}: default_window_seconds exceeds max_window_seconds"
            )
        expected = CANONICAL_STAGE_WINDOWS.get(row["tactic"])
        if expected is None:
            continue
        if (row["default_window_seconds"], row["max_window_seconds"]) != expected:
            errors.append(f"{row['tactic']}: stage windows must match the pinned v1 values")

    tiers = doc["tiers"]
    read = set(tiers["read-only"]["allowed_actions"])
    monitor = set(tiers["monitor"]["allowed_actions"])
    contain = set(tiers["contain"]["allowed_actions"])
    if not read <= monitor <= contain:
        errors.append("tiers must be cumulative: read-only <= monitor <= contain")

    for action in read:
        if action.startswith(("monitor.", "contain.")):
            errors.append(f"read-only tier contains non-read-only action: {action}")
    for action in monitor:
        if action.startswith("contain."):
            errors.append(f"monitor tier contains contain action: {action}")
    for action in contain:
        if action.startswith("monitor.") or action.startswith("contain."):
            continue
        if not action.startswith(
            ("telemetry.", "evidence.", "cti.", "attack.", "finding.", "hypothesis.", "report.")
        ):
            errors.append(f"contain tier contains unknown action: {action}")
    if "contain.rollback" in contain:
        errors.append("contain.rollback must not be a tier action; it is exempt")

    if tiers["contain"]["auto_execute"]:
        errors.append("contain must not auto-execute")
    if not tiers["contain"]["approval_required"]:
        errors.append("contain must require approval")
    if not tiers["contain"]["sandbox_required"]:
        errors.append("contain must require a sandbox")
    if tiers["monitor"]["approval_required"]:
        errors.append("monitor must not require approval")
    if not tiers["monitor"]["rollback_required"]:
        errors.append("monitor must require a rollback")

    if set(doc["prohibited"]) != CANONICAL_PROHIBITIONS:
        errors.append("prohibited must be exactly the eleven v1 prohibitions")

    rollback = doc["rollback"]
    if rollback["action_class"] != "contain.rollback":
        errors.append("rollback.action_class must be contain.rollback")
    if not rollback["exempt_from_approval"] or not rollback["exempt_from_sandbox"]:
        errors.append("rollback must be exempt from a second approval and sandbox")
    if not rollback["requires_original_approval_id"]:
        errors.append("rollback must reference the original approval")
    if not rollback["auto_revert_at_window_end"]:
        errors.append("rollback must auto-revert at window end")

    if doc["critic"]["budget_source"] != "budgets":
        errors.append("critic budgets must come from budgets")
    for duplicate in ("max_rounds_per_hunt", "max_rounds_per_finding"):
        if duplicate in doc["critic"]:
            errors.append(f"critic must not duplicate budget field: {duplicate}")

    audit = set(doc["audit"]["required_fields"])
    for field in ("org_id", "user_id", "data_scope", "tactic_context", "policy_hash"):
        if field not in audit:
            errors.append(f"audit is missing required field: {field}")

    binding = doc["approval"]["binding"]
    if not binding.get("tactics"):
        errors.append("approval binding must include every tactic context")

    if doc["approval"]["ttl_seconds"] != 900:
        errors.append("approval.ttl_seconds must be 900 for AUTHORITY-v1")
    if doc["window_policy"]["max_expansions_per_tactic"] != 4:
        errors.append("max_expansions_per_tactic must be 4 for AUTHORITY-v1")

    return errors


def main() -> int:
    schema, example = load()

    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(example), key=lambda error: list(error.path))
    if errors:
        for error in errors:
            print(f"example invalid: {list(error.path)}: {error.message}", file=sys.stderr)
        return 1

    for message in semantic_errors(example):
        print(f"semantic failure: {message}", file=sys.stderr)
    if semantic_errors(example):
        return 1

    negatives: list[tuple[str, Callable[[dict], None]]] = [
        ("read-only tier lists a contain action", lambda d: d["tiers"]["read-only"]["allowed_actions"].append("contain.host-isolate")),
        ("monitor tier lists a contain action", lambda d: d["tiers"]["monitor"]["allowed_actions"].append("contain.host-isolate")),
        ("contain tier lists rollback as a gated action", lambda d: d["tiers"]["contain"]["allowed_actions"].append("contain.rollback")),
        ("expand window more than four times", lambda d: d["window_policy"].__setitem__("max_expansions_per_tactic", 10)),
        ("approval TTL longer than 900 seconds", lambda d: d["approval"].__setitem__("ttl_seconds", 3600)),
        ("critic duplicates a reflection budget", lambda d: d["critic"].__setitem__("max_rounds_per_hunt", 3)),
        ("reflection rounds exceed v1", lambda d: d["budgets"].__setitem__("max_reflection_rounds_per_hunt", 10)),
        ("SOAR prohibition removed", lambda d: d["prohibited"].remove("Unsandboxed autonomous SOAR execution")),
        ("arbitrary prohibition added", lambda d: d["prohibited"].__setitem__(0, "Something else")),
        ("audit missing policy hash", lambda d: d["audit"].__setitem__("required_fields", [f for f in d["audit"]["required_fields"] if f != "policy_hash"])),
        ("audit missing data scope", lambda d: d["audit"].__setitem__("required_fields", [f for f in d["audit"]["required_fields"] if f != "data_scope"])),
        ("audit missing tactic context", lambda d: d["audit"].__setitem__("required_fields", [f for f in d["audit"]["required_fields"] if f != "tactic_context"])),
        ("monitor without rollback", lambda d: d["tiers"]["monitor"].__setitem__("rollback_required", False)),
        ("approval does not bind tactics", lambda d: d["approval"]["binding"].__setitem__("tactics", False)),
        ("rollback requires a second approval", lambda d: d["rollback"].__setitem__("exempt_from_approval", False)),
        ("agent may approve", lambda d: d["approval"].__setitem__("agent_may_approve", True)),
        ("production sandbox fallback", lambda d: d["sandbox"].__setitem__("production_fallback", "allow")),
        ("default tier is monitor", lambda d: d.__setitem__("default_tier", "monitor")),
        ("stage window value changed", lambda d: d["attack_stage_windows"][0].__setitem__("default_window_seconds", 3600)),
        ("stage window default exceeds max", lambda d: d["attack_stage_windows"][0].__setitem__("default_window_seconds", 700000)),
        ("monitor tier omits a read action (breaks cumulative)", lambda d: d["tiers"]["monitor"]["allowed_actions"].remove("report.write")),
    ]

    failures = 0
    for label, mutate in negatives:
        candidate = copy.deepcopy(example)
        mutate(candidate)
        schema_errors = list(validator.iter_errors(candidate))
        semantic = semantic_errors(candidate) if not schema_errors else []
        if not schema_errors and not semantic:
            print(f"negative control accepted when it should fail: {label}", file=sys.stderr)
            failures += 1

    if failures:
        return 1

    print(
        "authority-policy ok: schema valid, example valid, "
        f"{len(negatives)} negative controls rejected"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
