#!/usr/bin/env python3
"""Materialize one corpus scenario into a hunter seed and hidden ground truth.

    python corpus/materialize.py S-01-windows-phishing-to-lsass --out /tmp/run

Writes:

    <out>/seed.json                  hunter-visible: records + episode id, no labels
    <out>/hidden/<episode-id>.json   hidden ground truth, the directory named in
                                     #14's harness and never given to the hunter

`seed.json` carries the `dataset` ref and bundle-shaped `evidence` items, so
#14's harness (#10/#11) only has to add hunter outputs, budget, and costs; it
does not have to know the corpus layout. The seed is checked against
`evaluation/run_bundle.schema.json`, and the hidden file against the shape
`evaluation/lbath_eval/bundle.py` loads.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from corpus import model


def evidence_item_validator() -> Draft202012Validator:
    schema = json.loads(model.RUN_BUNDLE_SCHEMA_PATH.read_text(encoding="utf-8"))
    item_schema = schema["properties"]["evidence"]["items"]
    return Draft202012Validator(item_schema, format_checker=FormatChecker())


def ground_truth_validator() -> Draft202012Validator:
    """The hidden document shape, built from the evaluator's own loader rules."""
    return Draft202012Validator(
        {
            "type": "object",
            "additionalProperties": False,
            "required": ["episode_id", "malicious_event_ids", "steps"],
            "properties": {
                "episode_id": {"type": "string", "minLength": 1},
                "malicious_event_ids": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "string", "minLength": 1},
                },
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["step_id", "tactic", "event_ids"],
                        "properties": {
                            "step_id": {"type": "string", "minLength": 1},
                            "tactic": {"type": "string", "minLength": 1},
                            "event_ids": {
                                "type": "array",
                                "items": {"type": "string", "minLength": 1},
                            },
                            "context_event_ids": {
                                "type": "array",
                                "items": {"type": "string", "minLength": 1},
                            },
                        },
                    },
                },
            },
        },
        format_checker=FormatChecker(),
    )


def materialize(scenario: dict, manifest: dict) -> tuple[dict, dict]:
    """Return `(seed, ground_truth)` after validating both halves."""
    seed = model.scenario_seed(scenario, manifest)
    truth = model.ground_truth(scenario)

    validator = evidence_item_validator()
    for item in seed["evidence"]:
        errors = list(validator.iter_errors(item))
        if errors:
            first = errors[0]
            raise model.CorpusError(
                f"{scenario['scenario_id']}: record {item['record_id']!r} does not "
                f"match evaluation/run_bundle.schema.json evidence items: "
                f"{first.message}"
            )
    truth_errors = list(ground_truth_validator().iter_errors(truth))
    if truth_errors:
        raise model.CorpusError(
            f"{scenario['scenario_id']}: hidden ground truth is invalid: "
            f"{truth_errors[0].message}"
        )

    leaked = sorted(set(truth["malicious_event_ids"]) - set(
        item["record_id"] for item in seed["evidence"]
    ))
    if leaked:
        raise model.CorpusError(
            f"{scenario['scenario_id']}: ground-truth events {leaked} have no "
            "record in the seed, so they could never be scored"
        )
    return seed, truth


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario_id", help="scenario id, for example S-01-...")
    parser.add_argument("--out", required=True, help="directory to write into")
    args = parser.parse_args(argv)

    manifest = model.build_manifest()
    scenarios = {s["scenario_id"]: s for s in model.load_corpus()}
    if args.scenario_id not in scenarios:
        print(
            f"corpus: unknown scenario {args.scenario_id!r}; available: "
            + ", ".join(sorted(scenarios)),
            file=sys.stderr,
        )
        return 1

    seed, truth = materialize(scenarios[args.scenario_id], manifest)
    out = Path(args.out)
    (out / "hidden").mkdir(parents=True, exist_ok=True)
    seed_path = out / "seed.json"
    truth_path = out / "hidden" / f"{seed['episode_id']}.json"
    seed_path.write_text(json.dumps(seed, indent=2) + "\n", encoding="utf-8")
    truth_path.write_text(json.dumps(truth, indent=2) + "\n", encoding="utf-8")
    print(f"corpus: wrote {seed_path}")
    print(f"corpus: wrote {truth_path} (hidden argument for #14's harness)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
