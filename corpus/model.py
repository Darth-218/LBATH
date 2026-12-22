"""The TTP-sequence regression corpus: loading, digests, splits, and checks.

Ground truth for issue #13 lives here, in `scenarios/`. Nothing in this module
hands labels to a hunter: `scenario_seed` is the only hunter-visible product and
it contains no tactic, technique, role, or step field. `ground_truth` is the
hidden side and matches what `evaluation/lbath_eval/bundle.py` loads.

See `corpus/README.md` for the split/hold-out policy and the leakage checks.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parent
SCHEMA_PATH = ROOT / "schema.json"
SCENARIOS_DIR = ROOT / "scenarios"
MANIFEST_PATH = ROOT / "manifest.json"
REPORTS_DIR = ROOT / "reports"
RUN_BUNDLE_SCHEMA_PATH = ROOT.parent / "evaluation" / "run_bundle.schema.json"

DATASET_NAME = "lbath-ttp-corpus"
DATASET_VERSION = "v1"
DATASET_LICENSE = "CC-BY-4.0"
SPLITS = {"dev": "split-dev-v1", "holdout": "split-holdout-v1"}
TOLERANCE_S = 300
SOURCE = {
    "kind": "synthetic-authored",
    "description": (
        "Scenarios authored in-repo from MITRE ATT&CK technique descriptions. "
        "No real telemetry, tenant, host, credential, or customer data is used, "
        "copied, or derived."
    ),
    "references": ["https://attack.mitre.org/techniques/enterprise/"],
}


# Each telemetry family belongs to exactly one platform family (#8's adapters map
# a source to normalized fields; a source spanning two platforms would need two).
SOURCE_PLATFORMS = {
    "windows-event-log": "windows",
    "sysmon": "windows",
    "auditd": "linux",
    "cloudtrail": "cloud",
    "zeek": "network",
}


class CorpusError(ValueError):
    """The corpus, its manifest, or a scenario is unusable."""


def canonical(value: Any) -> str:
    """Canonical JSON text: sorted keys, no whitespace, UTF-8 preserved."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def attestation(name: str, passed: bool, detail: str) -> dict:
    return {"name": name, "passed": passed, "detail": detail}


def scenario_sha256(scenario: dict) -> str:
    """Hash of the scenario content, independent of formatting and line endings."""
    return sha256_text(canonical(scenario))


RECORD_FIELDS = ("platform", "source", "host", "timestamp", "summary")


def record_id(event: dict) -> str:
    """An opaque record id derived only from hunter-visible fields.

    Scenario event ids (`m1`, `c1`, `b1`) encode the role, so they never reach
    the seed or the ground truth. Hashing only the visible fields keeps the id
    stable when a label changes and gives the hunter nothing to classify.
    """
    visible = {key: event[key] for key in RECORD_FIELDS}
    return f"rec-{sha256_text(canonical(visible))[:16]}"


def record_sha256(episode: str, event: dict) -> str:
    """Integrity hash of one frozen evidence record, as a bundle would carry it.

    Keyed by the opaque episode id, never the descriptive scenario id: the
    hunter-visible side must not be a function of names that encode the answer.
    """
    frozen = {
        "episode_id": episode,
        "record": {key: event[key] for key in RECORD_FIELDS},
    }
    return sha256_text(canonical(frozen))


def _parse_time(value: str) -> datetime:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CorpusError(f"invalid timestamp {value!r}: {exc}") from exc


def validate_scenario(document: object, schema: dict | None = None) -> None:
    schema = schema or load_schema()
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))
    if not errors:
        return
    lines = []
    for error in errors:
        location = "$" + "".join(
            f"[{part}]" if isinstance(part, int) else f".{part}"
            for part in error.absolute_path
        )
        lines.append(f"{location}: {error.message}")
    scenario_id = document.get("scenario_id") if isinstance(document, dict) else None
    raise CorpusError(
        f"scenario {scenario_id!r} does not match corpus/schema.json:\n  "
        + "\n  ".join(lines)
    )


def load_scenario(path: Path, schema: dict | None = None) -> dict:
    path = Path(path)
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise CorpusError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise CorpusError(f"{path} is not valid JSON: {exc}") from exc
    validate_scenario(document, schema)
    if document["scenario_id"] != path.stem:
        raise CorpusError(
            f"{path.name}: scenario_id is {document['scenario_id']!r}; the file stem "
            "must match so a manifest entry traces to one file"
        )
    return document


def load_corpus() -> list[dict]:
    schema = load_schema()
    paths = sorted(SCENARIOS_DIR.glob("*.json"))
    if not paths:
        raise CorpusError(f"no scenarios in {SCENARIOS_DIR}")
    scenarios = [load_scenario(path, schema) for path in paths]
    ids = [scenario["scenario_id"] for scenario in scenarios]
    if len(set(ids)) != len(ids):
        raise CorpusError("scenario ids must be unique")
    check_scenarios(scenarios)
    return scenarios


def _windows_overlap(left: dict, right: dict) -> bool:
    return not (
        _parse_time(left["end"]) <= _parse_time(right["start"])
        or _parse_time(right["end"]) <= _parse_time(left["start"])
    )


def check_scenarios(scenarios: Iterable[dict]) -> list[str]:
    """Every structural rule the schema cannot express. Returns problem strings."""
    scenarios = list(scenarios)
    problems: list[str] = []

    for scenario in scenarios:
        where = scenario["scenario_id"]
        start = _parse_time(scenario["time_window"]["start"])
        end = _parse_time(scenario["time_window"]["end"])
        if start >= end:
            problems.append(f"{where}: time_window start must be before end")

        events = {event["event_id"]: event for event in scenario["events"]}
        if len(events) != len(scenario["events"]):
            problems.append(f"{where}: event ids must be unique")
            continue
        opaque = [record_id(event) for event in scenario["events"]]
        if len(set(opaque)) != len(opaque):
            problems.append(
                f"{where}: two events have identical hunter-visible fields, so "
                "their opaque record ids collide"
            )
        step_ids = [step["step_id"] for step in scenario["steps"]]
        if len(set(step_ids)) != len(step_ids):
            problems.append(f"{where}: step ids must be unique")

        seen: dict[str, str] = {}
        for step in scenario["steps"]:
            for event_id in step["event_ids"]:
                if event_id in seen:
                    problems.append(
                        f"{where}: event {event_id!r} is owned by steps "
                        f"{seen[event_id]!r} and {step['step_id']!r}; GT events "
                        "must be disjoint across steps"
                    )
                seen[event_id] = step["step_id"]
                event = events.get(event_id)
                if event is not None and event["platform"] != step["platform"]:
                    problems.append(
                        f"{where}: step {step['step_id']!r} is a {step['platform']} "
                        f"step but event {event_id!r} is {event['platform']}"
                    )

        for event in scenario["events"]:
            moment = _parse_time(event["timestamp"])
            if not start <= moment <= end:
                problems.append(
                    f"{where}: event {event['event_id']!r} falls outside the "
                    "scenario time window"
                )
            if event["platform"] not in scenario["platforms"]:
                problems.append(
                    f"{where}: event {event['event_id']!r} has platform "
                    f"{event['platform']!r} that the scenario does not declare"
                )
            expected_platform = SOURCE_PLATFORMS.get(event["source"])
            if expected_platform != event["platform"]:
                problems.append(
                    f"{where}: event {event['event_id']!r} has source "
                    f"{event['source']!r} ({expected_platform} family) but platform "
                    f"{event['platform']!r}"
                )

        malicious = {e["event_id"] for e in scenario["events"] if e["role"] == "malicious"}
        if malicious != set(seen):
            missing = sorted(malicious - set(seen))
            extra = sorted(set(seen) - malicious)
            problems.append(
                f"{where}: malicious events and step event ids disagree "
                f"(unused malicious {missing}, unknown {extra})"
            )

        context = {e["event_id"] for e in scenario["events"] if e["role"] == "context"}
        referenced: set[str] = set()
        context_owner: dict[str, str] = {}
        for step in scenario["steps"]:
            for event_id in step.get("context_event_ids") or []:
                if event_id not in events:
                    problems.append(
                        f"{where}: step {step['step_id']!r} cites unknown context "
                        f"event {event_id!r}"
                    )
                elif events[event_id]["role"] != "context":
                    problems.append(
                        f"{where}: step {step['step_id']!r} cites {event_id!r} as "
                        f"context but it is {events[event_id]['role']!r}"
                    )
                if event_id in context_owner and context_owner[event_id] != step["step_id"]:
                    problems.append(
                        f"{where}: context event {event_id!r} is cited by steps "
                        f"{context_owner[event_id]!r} and {step['step_id']!r}; a "
                        "context flag must credit exactly one step"
                    )
                context_owner.setdefault(event_id, step["step_id"])
                referenced.add(event_id)
        unused = sorted(context - referenced)
        if unused:
            problems.append(
                f"{where}: context events {unused} are never cited by a step"
            )

    by_split: dict[str, list[dict]] = {"dev": [], "holdout": []}
    for scenario in scenarios:
        by_split[scenario["split"]].append(scenario)
    if not by_split["dev"] or not by_split["holdout"]:
        problems.append("both splits must be non-empty")

    dev_tenants = {s["tenant"]["id"] for s in by_split["dev"]}
    holdout_tenants = {s["tenant"]["id"] for s in by_split["holdout"]}
    shared = sorted(dev_tenants & holdout_tenants)
    if shared:
        problems.append(
            f"hold-out tenants {shared} also appear in dev; hold-out tenants must "
            "be disjoint"
        )
    for dev in by_split["dev"]:
        for holdout in by_split["holdout"]:
            if _windows_overlap(dev["time_window"], holdout["time_window"]):
                problems.append(
                    f"dev window of {dev['scenario_id']!r} overlaps hold-out window "
                    f"of {holdout['scenario_id']!r}; hold-out windows must be "
                    "disjoint"
                )

    # Both tactics must appear in *both* splits, which is what the paper's
    # tactic-coverage table and README claim. A corpus-wide check would pass with
    # both tactics in dev only.
    for split, members in by_split.items():
        split_tactics = {
            step["tactic"] for scenario in members for step in scenario["steps"]
        }
        for required in ("Initial Access", "Credential Access"):
            if required not in split_tactics:
                problems.append(
                    f"{split}: no {required} step; both splits must carry both tactics"
                )
    platforms = {event["platform"] for scenario in scenarios for event in scenario["events"]}
    for platform in ("windows", "linux", "cloud", "network"):
        if platform not in platforms:
            problems.append(f"the corpus must cover {platform} telemetry")

    return problems


def episode_id(scenario: dict) -> str:
    """An opaque, stable episode id: the content digest, never the descriptive id.

    `S-01-windows-phishing-to-lsass` names the tactic path it is testing, so it is
    never hunter-visible. The digest depends only on the scenario content, so the
    same scenario always materializes to the same episode and ground-truth file.
    """
    return f"ep-{scenario_sha256(scenario)[:16]}"


def bundle_dataset(scenario: dict, manifest: dict) -> dict:
    """The `dataset` ref a *harness* attaches when assembling a run bundle.

    Deliberately not part of the seed: `manifest_sha256` resolves, through the
    committed manifest, to this scenario's tactics and split, and
    `holdout_split_id` is a split classification. Both are evaluation-side facts
    the hunter never needs, so #14's harness adds them after the run.
    """
    return {
        "name": manifest["dataset"]["name"],
        "version": manifest["dataset"]["version"],
        "manifest_sha256": manifest["manifest_sha256"],
        "holdout_split_id": SPLITS[scenario["split"]],
        "tolerance_s": manifest["dataset"]["tolerance_s"],
    }


def evidence_items(scenario: dict) -> list[dict]:
    """The hunter-visible records, shaped as bundle `evidence` items.

    Carries what a hunt needs to reason about a record -- platform family, source,
    host, time, and a plain-language summary -- and nothing that says whether it
    is malicious or what it is worth. `summary` is the authored description, not
    the tactic: it never contains a label string (checked by `seed_label_leaks`).
    """
    episode = episode_id(scenario)
    items = []
    for event in scenario["events"]:
        opaque = record_id(event)
        items.append(
            {
                "record_id": opaque,
                "event_id": opaque,
                "platform": event["platform"],
                "source": event["source"],
                "host": event["host"],
                "timestamp": event["timestamp"],
                "summary": event["summary"],
                "sha256": record_sha256(episode, event),
            }
        )
    return items


def _string_values(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _string_values(item)
    elif isinstance(value, list):
        for item in value:
            yield from _string_values(item)


def seed_keys(value: Any) -> set[str]:
    """Every key anywhere in a seed, at any depth."""
    found: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            found.add(key)
            found |= seed_keys(item)
    elif isinstance(value, list):
        for item in value:
            found |= seed_keys(item)
    return found


LABEL_KEYS = frozenset(
    {
        "tactic",
        "technique",
        "role",
        "steps",
        "step_id",
        "malicious",
        "malicious_event_ids",
        "split",
        "scenario_id",
        "title",
    }
)


def label_values(scenario: dict) -> set[str]:
    """Every hunter-visible string must be free of these values.

    Ids and names of the scenario and its techniques, the tactic labels, and the
    split id: anything whose appearance in the seed would classify the episode.
    """
    values = {scenario["scenario_id"], scenario["title"], *SPLITS.values()}
    for step in scenario["steps"]:
        values.add(step["tactic"])
        values.add(step["technique"]["id"])
        values.add(step["technique"]["name"])
    return {value.strip() for value in values if value and value.strip()}


def seed_label_leaks(seed: dict, scenario: dict) -> list[str]:
    """Values in the seed that carry this scenario's labels. Empty means clean."""
    leaks: list[str] = []
    for label in sorted(label_values(scenario)):
        needle = label.lower()
        for value in _string_values(seed):
            if needle in value.lower():
                leaks.append(f"{label!r} appears in seed value {value!r}")
                break
    return leaks


def tool_schema_attestation(seed: dict) -> dict:
    """Computed: the seed exposes no label field, at any depth."""
    labels = sorted(LABEL_KEYS & seed_keys(seed))
    if labels:
        return attestation(
            "tool-schema", False, f"hunter-visible seed exposes label field(s) {labels}"
        )
    return attestation(
        "tool-schema",
        True,
        "no hunter-visible field names a tactic, technique, role, step, or split",
    )


def split_isolation_attestation(scenarios: Iterable[dict]) -> dict:
    """Computed: hold-out tenants and windows are disjoint from dev."""
    scenarios = list(scenarios)
    dev = [s for s in scenarios if s["split"] == "dev"]
    holdout = [s for s in scenarios if s["split"] == "holdout"]
    if not dev or not holdout:
        return attestation("split-isolation", False, "both splits must be populated")
    shared = sorted({s["tenant"]["id"] for s in dev} & {s["tenant"]["id"] for s in holdout})
    if shared:
        return attestation(
            "split-isolation", False, f"hold-out tenants {shared} also appear in dev"
        )
    overlaps = [
        (left["scenario_id"], right["scenario_id"])
        for left in dev
        for right in holdout
        if _windows_overlap(left["time_window"], right["time_window"])
    ]
    if overlaps:
        return attestation(
            "split-isolation", False, f"dev/hold-out windows overlap: {overlaps[:3]}"
        )
    return attestation(
        "split-isolation",
        True,
        f"{len(dev)} dev tenants and windows are disjoint from {len(holdout)} hold-out ones",
    )


def scenario_seed(scenario: dict) -> dict:
    """Everything a run may see: records and an opaque episode id, no labels.

    The seed deliberately has no `scenario_id` and no `dataset` ref: the committed
    manifest resolves a dataset digest to this scenario's tactics and split, so
    both are harness-side facts (`bundle_dataset`) rather than seed fields.
    """
    return {
        "episode_id": episode_id(scenario),
        "suite": scenario["suites"],
        "platforms": list(scenario["platforms"]),
        "evidence": evidence_items(scenario),
    }


def ground_truth(scenario: dict) -> dict:
    """The hidden side: exactly the document `load_ground_truth` expects.

    Event references use the same opaque record ids as the seed, so the
    scenario's role-encoded ids (`m1`, `c1`) stay inside `scenarios/`.
    """
    opaque = {event["event_id"]: record_id(event) for event in scenario["events"]}
    return {
        "episode_id": episode_id(scenario),
        "malicious_event_ids": sorted(
            opaque[event["event_id"]]
            for event in scenario["events"]
            if event["role"] == "malicious"
        ),
        "steps": [
            {
                "step_id": step["step_id"],
                "tactic": step["tactic"],
                "event_ids": [opaque[event_id] for event_id in step["event_ids"]],
                "context_event_ids": [
                    opaque[event_id]
                    for event_id in step.get("context_event_ids") or []
                ],
            }
            for step in scenario["steps"]
        ],
    }


def tactic_counts(scenarios: Iterable[dict]) -> dict[str, dict[str, int]]:
    counts: dict[str, dict[str, int]] = {}
    for scenario in scenarios:
        for step in scenario["steps"]:
            bucket = counts.setdefault(
                step["tactic"], {"dev": 0, "holdout": 0, "steps": 0}
            )
            bucket[scenario["split"]] += 1
            bucket["steps"] += 1
    return dict(sorted(counts.items()))


def platform_counts(scenarios: Iterable[dict]) -> dict[str, dict[str, int]]:
    counts: dict[str, dict[str, int]] = {}
    for scenario in scenarios:
        for platform in scenario["platforms"]:
            bucket = counts.setdefault(
                platform, {"dev": 0, "holdout": 0, "scenarios": 0}
            )
            bucket[scenario["split"]] += 1
            bucket["scenarios"] += 1
    return dict(sorted(counts.items()))


def build_manifest() -> dict:
    scenarios = load_corpus()
    splits: dict[str, dict] = {}
    for split, split_id in SPLITS.items():
        members = [s for s in scenarios if s["split"] == split]
        splits[split] = {
            "split_id": split_id,
            "scenarios": sorted(s["scenario_id"] for s in members),
            "tenants": sorted({s["tenant"]["id"] for s in members}),
            "time_windows": sorted(
                (
                    {
                        "start": s["time_window"]["start"],
                        "end": s["time_window"]["end"],
                    }
                    for s in members
                ),
                key=lambda window: window["start"],
            ),
        }

    manifest: dict[str, Any] = {
        "manifest_version": 1,
        "dataset": {
            "name": DATASET_NAME,
            "version": DATASET_VERSION,
            "license": DATASET_LICENSE,
            "tolerance_s": TOLERANCE_S,
            "source": SOURCE,
        },
        "suites": sorted({suite for s in scenarios for suite in s["suites"]}),
        "scenarios": [
            {
                "scenario_id": s["scenario_id"],
                "path": f"scenarios/{s['scenario_id']}.json",
                "sha256": scenario_sha256(s),
                "split": s["split"],
                "tenant": s["tenant"]["id"],
                "platforms": list(s["platforms"]),
                "tactics": sorted({step["tactic"] for step in s["steps"]}),
            }
            for s in scenarios
        ],
        "splits": splits,
        "coverage": {
            "tactics": tactic_counts(scenarios),
            "platforms": platform_counts(scenarios),
        },
    }
    manifest["manifest_sha256"] = manifest_digest(manifest)
    return manifest


def manifest_digest(manifest: dict) -> str:
    """sha256 over the manifest without its own digest field."""
    body = {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    return sha256_text(canonical(body))


def check() -> list[str]:
    """Compare the committed manifest and report with the scenarios on disk."""
    problems = check_scenarios(load_corpus())
    try:
        committed = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return problems + [f"cannot read corpus/manifest.json: {exc}"]
    expected = build_manifest()
    if committed != expected:
        if committed.get("manifest_sha256") != expected["manifest_sha256"]:
            problems.append(
                "manifest_sha256 is stale: run `python corpus/build.py`"
            )
        else:
            problems.append(
                "corpus/manifest.json differs from the scenarios outside the digest"
            )
    try:
        report = (REPORTS_DIR / "coverage.md").read_text(encoding="utf-8")
    except OSError as exc:
        problems.append(f"cannot read corpus/reports/coverage.md: {exc}")
    else:
        if report != render_coverage(expected):
            problems.append(
                "corpus/reports/coverage.md is stale: run `python corpus/build.py`"
            )
    return problems


def _split_table(split: str, manifest: dict) -> list[str]:
    info = manifest["splits"][split]
    lines = [
        f"### `{split}` — `{info['split_id']}`",
        "",
        f"- Tenants: {', '.join(f'`{t}`' for t in info['tenants'])}",
        f"- Time windows: "
        + "; ".join(
            f"`{w['start']}` → `{w['end']}`" for w in info["time_windows"]
        ),
        f"- Scenarios ({len(info['scenarios'])}): "
        + ", ".join(f"`{s}`" for s in info["scenarios"]),
        "",
    ]
    return lines


def render_coverage(manifest: dict) -> str:
    """Paper-ready coverage tables. Generated: never hand-edit this file."""
    tactics = manifest["coverage"]["tactics"]
    platforms = manifest["coverage"]["platforms"]
    lines = [
        "# Corpus coverage (generated)",
        "",
        "Generated by `python corpus/build.py` from `corpus/scenarios/`. Do not edit",
        "by hand: change a scenario and regenerate.",
        "",
        f"- Dataset: `{manifest['dataset']['name']}` version "
        f"`{manifest['dataset']['version']}`",
        f"- License: `{manifest['dataset']['license']}` — "
        f"{manifest['dataset']['source']['description']}",
        f"- Manifest digest: `{manifest['manifest_sha256']}`",
        f"- Suites: {', '.join(f'`{s}`' for s in manifest['suites'])}",
        "",
        "## Split assignment",
        "",
    ]
    lines += _split_table("dev", manifest)
    lines += _split_table("holdout", manifest)
    lines += [
        "## Tactic coverage",
        "",
        "`Initial Access` and `Credential Access` are the two tactics the paper's",
        "tactic-coverage analysis must name explicitly; both appear in both splits.",
        "",
        "| Tactic | dev | holdout | steps |",
        "| --- | --- | --- | --- |",
    ]
    for tactic, counts in tactics.items():
        name = f"**{tactic}**" if tactic in ("Initial Access", "Credential Access") else tactic
        lines.append(
            f"| {name} | {counts['dev']} | {counts['holdout']} | {counts['steps']} |"
        )
    lines += [
        "",
        "## Platform coverage",
        "",
        "Adapters for these families are tracked by #8; scenarios declare the",
        "family and never its raw field names.",
        "",
        "| Platform | dev | holdout | scenarios |",
        "| --- | --- | --- | --- |",
    ]
    for platform, counts in platforms.items():
        lines.append(
            f"| {platform} | {counts['dev']} | {counts['holdout']} | "
            f"{counts['scenarios']} |"
        )
    lines += [
        "",
        "## Scenario index",
        "",
        "| Scenario | Split | Tenant | Platforms | Tactics |",
        "| --- | --- | --- | --- | --- |",
    ]
    for entry in manifest["scenarios"]:
        lines.append(
            f"| `{entry['scenario_id']}` | {entry['split']} | `{entry['tenant']}` | "
            f"{', '.join(entry['platforms'])} | {', '.join(entry['tactics'])} |"
        )
    lines.append("")
    return "\n".join(lines)
