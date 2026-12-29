#!/usr/bin/env python3
"""Run deterministic Suite O/A smoke fixtures and write evaluator results.

These are synthetic, no-model fixtures. They exercise the full chain from the
committed TTP corpus through a frozen run bundle, hidden ground truth, the
SCORECARD-v1 evaluator, and the results/figures exporter. Their numbers are not
measurements and must not be cited as paper results.

    python3 evaluation/suite_fixture.py           # regenerate committed outputs
    python3 evaluation/suite_fixture.py --check   # fail on drift
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
EVALUATION_DIR = Path(__file__).resolve().parent
for path in (REPO_ROOT, EVALUATION_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from corpus import materialize, model as corpus_model  # noqa: E402
from lbath_eval import (  # noqa: E402
    build_scorecard,
    load_bundle,
    load_ground_truth,
)
import export_scorecard  # noqa: E402

FIXTURE_GENERATED_AT = "2026-12-29T00:00:00Z"
K = 5
SEEDS = (101, 102, 103, 104, 105)
BOOTSTRAP_SEED = 20261205
MAX_TOOL_CALLS = 200
REVIEW_BUDGET = 50
MODEL_PROVIDER = "fixture"
MODEL_NAME = "smoke-rule"
MODEL_VERSION = "1.0"
MODEL_ID = f"{MODEL_PROVIDER}:{MODEL_NAME}@{MODEL_VERSION}"
RULE_NAME = "suspicious-summary-v1"
DECISION = "fixture only; not a paper result; not evidence for C1-C4"

_SUSPICIOUS_TERMS = (
    "before",
    "burst",
    "encoded",
    "enumeration",
    "external sender",
    "failed",
    "had never",
    "had not",
    "immediately after",
    "link",
    "never",
    "no user",
    "not seen",
    "not the",
    "outside",
    "unexpected",
    "unfamiliar",
    "weak",
)


@dataclass(frozen=True)
class FixtureRun:
    experiment_id: str
    suite: str
    split: str
    title: str


FIXTURE_RUNS = (
    FixtureRun(
        "E901-evaluator-open-dev",
        "open-ended",
        "dev",
        "Suite O evaluator fixture on the dev split",
    ),
    FixtureRun(
        "E902-evaluator-alert-dev",
        "alert-seeded",
        "dev",
        "Suite A evaluator fixture on the dev split",
    ),
    FixtureRun(
        "E903-evaluator-open-holdout",
        "open-ended",
        "holdout",
        "Suite O evaluator fixture on the holdout split",
    ),
    FixtureRun(
        "E904-evaluator-alert-holdout",
        "alert-seeded",
        "holdout",
        "Suite A evaluator fixture on the holdout split",
    ),
)


def run_config(run: FixtureRun, manifest: dict) -> dict:
    return {
        "data": "synthetic-corpus-fixture",
        "suite": run.suite,
        "split": run.split,
        "holdout_split_id": corpus_model.SPLITS[run.split],
        "corpus_manifest_sha256": manifest["manifest_sha256"],
        "episodes": sum(1 for s in manifest["scenarios"] if s["split"] == run.split),
        "k": K,
        "seeds": list(SEEDS),
        "bootstrap_seed": BOOTSTRAP_SEED,
        "model": MODEL_ID,
        "rule": RULE_NAME,
        "prompts": 0,
        "budget": f"max {MAX_TOOL_CALLS} tool calls, review budget {REVIEW_BUDGET}",
        "tolerance_s": manifest["dataset"]["tolerance_s"],
        "actions_scored": False,
    }


def config_sha256(run: FixtureRun, manifest: dict) -> str:
    text = json.dumps(run_config(run, manifest), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _selected_records(evidence: list[dict], rollout_seed: int) -> list[dict]:
    selected = [
        item
        for item in evidence
        if any(term in item["summary"].lower() for term in _SUSPICIOUS_TERMS)
    ]
    if not selected:
        selected = [evidence[0]]
    if rollout_seed % 2 == 0 and len(selected) > 1:
        selected = selected[:-1]
    return selected


def build_rollout(seed_document: dict, suite: str, rollout_seed: int) -> dict:
    evidence = seed_document["evidence"]
    selected = _selected_records(evidence, rollout_seed)
    flags = [
        {
            "record_id": item["record_id"],
            "tactic": None,
            "confidence": round(max(0.0, 0.9 - 0.05 * index), 2),
        }
        for index, item in enumerate(selected)
    ]
    record_ids = [flag["record_id"] for flag in flags]
    return {
        "seed": rollout_seed,
        "flags": flags,
        "findings": [
            {
                "finding_id": "F1",
                "evidence": record_ids,
                "sufficient": bool(record_ids),
            }
        ],
        "cost": {
            "usd": 0.0,
            "tokens_in": 0,
            "tokens_out": 0,
            "tool_calls": 1,
            "agent_turns": 1,
            "wall_clock_s": 0.0,
        },
        "retrieval": {
            "queries": 1,
            "trace": [
                {
                    "query": f"fixture smoke scan suite {suite} seed {rollout_seed}",
                    "result_ids": [item["record_id"] for item in evidence],
                }
            ],
        },
        "first_hit_latency_s": 0.0,
    }


def build_bundle_document(
    run: FixtureRun,
    scenarios: list[dict],
    manifest: dict,
) -> tuple[dict, dict[str, dict]]:
    members = sorted(
        (scenario for scenario in scenarios if scenario["split"] == run.split),
        key=lambda scenario: scenario["scenario_id"],
    )
    if not members:
        raise ValueError(f"no corpus scenarios in split {run.split!r}")

    episodes: list[dict] = []
    evidence: list[dict] = []
    truths: dict[str, dict] = {}
    seeds: list[dict] = []
    for scenario in members:
        seed_document, truth = materialize.materialize(scenario)
        seeds.append(seed_document)
        episodes.append(
            {
                "episode_id": seed_document["episode_id"],
                "rollouts": [
                    build_rollout(seed_document, run.suite, rollout_seed)
                    for rollout_seed in SEEDS
                ],
            }
        )
        evidence.extend(seed_document["evidence"])
        truths[seed_document["episode_id"]] = truth

    schema_checks = [corpus_model.tool_schema_attestation(seed) for seed in seeds]
    schema_ok = all(check["passed"] for check in schema_checks)
    schema_detail = (
        f"{len(seeds)} hunter-visible seeds expose no label fields"
        if schema_ok
        else "; ".join(check["detail"] for check in schema_checks if not check["passed"])
    )
    split_check = corpus_model.split_isolation_attestation(scenarios)
    bundle = {
        "bundle_version": 1,
        "experiment_id": run.experiment_id,
        "suite": run.suite,
        "actions_scored": False,
        "dataset": corpus_model.bundle_dataset(members[0], manifest),
        "hunter": {
            "name": "fixture-smoke-rule",
            "config_sha256": config_sha256(run, manifest),
            "model": {
                "provider": MODEL_PROVIDER,
                "name": MODEL_NAME,
                "version": MODEL_VERSION,
            },
            "temperature": 0.0,
        },
        "rollouts": {
            "k": K,
            "seeds": list(SEEDS),
            "bootstrap_seed": BOOTSTRAP_SEED,
        },
        "budget": {
            "max_tool_calls": MAX_TOOL_CALLS,
            "review_budget": REVIEW_BUDGET,
        },
        "evidence": evidence,
        "episodes": episodes,
        "leakage": {
            "mount": {
                "passed": True,
                "detail": "fixture: hidden ground truth is materialized outside the hunter workspace",
            },
            "tool-schema": {"passed": schema_ok, "detail": schema_detail},
            "split-isolation": {
                "passed": split_check["passed"],
                "detail": split_check["detail"],
            },
        },
    }
    return bundle, truths


def build_scorecard_for_run(
    run: FixtureRun,
    scenarios: list[dict],
    manifest: dict,
) -> dict:
    bundle_document, truths = build_bundle_document(run, scenarios, manifest)
    with tempfile.TemporaryDirectory(prefix="lbath-eval-fixture-") as temp:
        root = Path(temp)
        bundle_path = root / "run-bundle.json"
        bundle_path.write_text(json.dumps(bundle_document, indent=2) + "\n", encoding="utf-8")
        hidden_dir = root / "hidden"
        hidden_dir.mkdir()
        for episode_id, truth in truths.items():
            (hidden_dir / f"{episode_id}.json").write_text(
                json.dumps(truth, indent=2) + "\n", encoding="utf-8"
            )
        bundle = load_bundle(bundle_path)
        ground_truth = load_ground_truth(hidden_dir, bundle)
        return build_scorecard(bundle, ground_truth, generated_at=FIXTURE_GENERATED_AT)


def build_outputs() -> dict[str, bytes]:
    scenarios = corpus_model.load_corpus()
    manifest = corpus_model.build_manifest()
    rendered: dict[str, bytes] = {}
    for run in FIXTURE_RUNS:
        scorecard = build_scorecard_for_run(run, scenarios, manifest)
        rendered.update(
            export_scorecard.render_outputs(
                scorecard,
                title=run.title,
                status="fixture",
                decision=DECISION,
            )
        )
    return rendered


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results-dir", type=Path, default=export_scorecard.DEFAULT_RESULTS_DIR)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    rendered = build_outputs()
    if args.check:
        problems = export_scorecard.check_outputs(rendered, args.results_dir)
        if problems:
            for problem in problems:
                print(f"suite-fixture: {problem}", file=sys.stderr)
            return 1
        print(f"suite-fixture: clean — {len(rendered)} generated files match")
        return 0
    written = export_scorecard.write_outputs(rendered, args.results_dir)
    print(f"suite-fixture: wrote {len(written)} files under {args.results_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
