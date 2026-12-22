#!/usr/bin/env python3
"""Validate `experiments/registry.yaml`.

Checks:
  - YAML parses and matches `experiments/registry.schema.json`.
  - Experiment ids are unique and match `E###-short-name`.
  - Completed and fixture entries record provenance: config, command, seeds,
    model version, prompts, traces, outputs, artifacts and decision; every
    declared path exists on disk.
  - Every machine-readable result file under `results/` names an experiment id
    that is registered here.
  - Every reproduction manifest under `reproduce/manifests/` names an
    experiment id that is registered here.

Exit 0 on success, 1 on any problem.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ID_RE = re.compile(r"^E[0-9]{3}-[a-z0-9]+(-[a-z0-9]+)*$")
PATH_FIELDS = ("inputs", "outputs", "artifacts", "prompts", "traces")


def validate(root: Path = ROOT) -> list[str]:
    import yaml
    from jsonschema import Draft202012Validator

    registry_path = root / "experiments" / "registry.yaml"
    schema_path = root / "experiments" / "registry.schema.json"
    results_dir = root / "results"
    manifests_dir = root / "reproduce" / "manifests"

    problems: list[str] = []

    if not registry_path.is_file():
        return [f"missing {registry_path}"]
    try:
        registry = yaml.safe_load(registry_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return [f"cannot parse YAML: {exc}"]

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(registry), key=lambda e: list(e.absolute_path))
    for error in errors:
        location = "$" + "".join(
            f"[{part}]" if isinstance(part, int) else f".{part}"
            for part in error.absolute_path
        )
        problems.append(f"schema: {location}: {error.message}")

    experiments = registry.get("experiments", []) if isinstance(registry, dict) else []
    ids = [e.get("id") for e in experiments if isinstance(e, dict)]
    if len(ids) != len(set(ids)):
        problems.append("duplicate experiment ids")
    for eid in ids:
        if not isinstance(eid, str) or not ID_RE.match(eid):
            problems.append(f"bad experiment id {eid!r}")

    by_id = {e["id"]: e for e in experiments if isinstance(e, dict) and "id" in e}

    for experiment in experiments:
        if not isinstance(experiment, dict):
            continue
        eid = experiment.get("id", "<unknown>")
        status = experiment.get("status")
        for field in PATH_FIELDS:
            for path in experiment.get(field, []) or []:
                full = root / path
                if status in ("completed", "fixture") and not full.exists():
                    problems.append(f"{eid}: missing {field} path {path}")
        if status == "completed" and not experiment.get("outputs"):
            problems.append(f"{eid}: completed experiment has no outputs")
        if status == "completed" and not experiment.get("decision"):
            problems.append(f"{eid}: completed experiment has no decision")

    # Every machine-readable result must name a registered experiment.
    if results_dir.is_dir():
        for path in sorted(results_dir.glob("*.json")):
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                problems.append(f"results: cannot read {path.name}: {exc}")
                continue
            eid = payload.get("experiment") if isinstance(payload, dict) else None
            if eid is None:
                problems.append(f"results/{path.name}: no 'experiment' field")
            elif eid not in by_id:
                problems.append(
                    f"results/{path.name}: experiment {eid!r} is not in the registry"
                )

    # Every reproduction manifest must name a registered experiment.
    if manifests_dir.is_dir():
        for path in sorted(manifests_dir.glob("*.y*ml")):
            try:
                manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
            except (OSError, yaml.YAMLError) as exc:
                problems.append(f"manifests/{path.name}: cannot read: {exc}")
                continue
            eid = manifest.get("experiment_id") if isinstance(manifest, dict) else None
            if eid is None:
                problems.append(f"manifests/{path.name}: no 'experiment_id' field")
            elif eid not in by_id:
                problems.append(
                    f"manifests/{path.name}: experiment {eid!r} is not in the registry"
                )

    return problems


def main() -> int:
    try:
        import yaml  # noqa: F401
    except ImportError as exc:
        print(f"registry: missing dependency PyYAML ({exc})", file=sys.stderr)
        return 1
    try:
        import jsonschema  # noqa: F401
    except ImportError as exc:
        print(f"registry: missing dependency jsonschema ({exc})", file=sys.stderr)
        return 1

    registry_path = ROOT / "experiments" / "registry.yaml"
    if not registry_path.is_file():
        print(f"registry: missing {registry_path}", file=sys.stderr)
        return 1

    problems = validate(ROOT)
    if problems:
        for problem in problems:
            print(f"registry: {problem}", file=sys.stderr)
        return 1

    import yaml

    registry = yaml.safe_load(registry_path.read_text(encoding="utf-8"))
    experiments = registry.get("experiments", [])
    print(
        f"registry: clean — {len(experiments)} experiments "
        f"({sum(1 for e in experiments if e.get('status') == 'completed')} completed, "
        f"{sum(1 for e in experiments if e.get('status') == 'planned')} planned, "
        f"{sum(1 for e in experiments if e.get('status') == 'fixture')} fixture)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
