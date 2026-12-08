#!/usr/bin/env python3
"""Validate `experiments/registry.yaml`.

Checks:
  - YAML parses and matches `experiments/registry.schema.json`.
  - Experiment ids are unique and match `E###-short-name`.
  - Every experiment's declared inputs/outputs/artifacts exist on disk when
    the experiment is `completed` or `fixture`.
  - Every machine-readable result file under `results/` names an experiment id
    that is registered here.

Exit 0 on success, 1 on any problem.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REGISTRY_PATH = ROOT / "experiments" / "registry.yaml"
SCHEMA_PATH = ROOT / "experiments" / "registry.schema.json"
RESULTS_DIR = ROOT / "results"

ID_RE = re.compile(r"^E[0-9]{3}-[a-z0-9]+(-[a-z0-9]+)*$")


def main() -> int:
    try:
        import yaml
    except ImportError as exc:
        print(f"registry: missing dependency PyYAML ({exc})", file=sys.stderr)
        return 1
    try:
        from jsonschema import Draft202012Validator
    except ImportError as exc:
        print(f"registry: missing dependency jsonschema ({exc})", file=sys.stderr)
        return 1

    problems: list[str] = []

    if not REGISTRY_PATH.is_file():
        print(f"registry: missing {REGISTRY_PATH}", file=sys.stderr)
        return 1
    try:
        registry = yaml.safe_load(REGISTRY_PATH.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        print(f"registry: cannot parse YAML: {exc}", file=sys.stderr)
        return 1

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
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
        for field in ("inputs", "outputs", "artifacts"):
            for path in experiment.get(field, []) or []:
                full = ROOT / path
                if status in ("completed", "fixture") and not full.exists():
                    problems.append(f"{eid}: missing {field} path {path}")
        if status == "completed" and not experiment.get("outputs"):
            problems.append(f"{eid}: completed experiment has no outputs")
        if status == "completed" and not experiment.get("decision"):
            problems.append(f"{eid}: completed experiment has no decision")

    # Every machine-readable result must name a registered experiment.
    if RESULTS_DIR.is_dir():
        for path in sorted(RESULTS_DIR.glob("*.json")):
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

    if problems:
        for problem in problems:
            print(f"registry: {problem}", file=sys.stderr)
        return 1

    print(
        f"registry: clean — {len(experiments)} experiments "
        f"({sum(1 for e in experiments if e.get('status') == 'completed')} completed, "
        f"{sum(1 for e in experiments if e.get('status') == 'planned')} planned)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
