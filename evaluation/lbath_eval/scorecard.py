"""Assemble and validate a SCORECARD-v1 scorecard.

This is the only module allowed to produce the output document. It computes
nothing itself: metrics come from `metrics.py`, aggregation from
`aggregate.py`, leakage verdicts from `leakage.py`. Its job is to put them in
the frozen shape and refuse to emit anything that does not validate.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from .aggregate import (
    Interval,
    episode_mean,
    failed_bars,
    macro_interval,
    mean,
    tactic_table,
)
from .bundle import BundleError, RunBundle
from .contract import (
    CONTRACT_VERSION,
    EVALUATOR_VERSION,
    SCHEMA_VERSION,
    SCORECARD_SCHEMA_PATH,
)
from .credit import GroundTruth
from .leakage import collect_checks
from .metrics import RolloutMetrics, TacticOutcome, score_rollout


class ScorecardError(ValueError):
    """The scorecard does not validate against the frozen schema."""


def validate_scorecard(document: dict) -> None:
    """Refuse to emit a scorecard the frozen schema would reject."""
    schema = json.loads(SCORECARD_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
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
    raise ScorecardError(
        f"scorecard for {document.get('experiment_id')!r} does not match "
        "artifacts/scorecard-v1/scorecard.schema.json:\n  " + "\n  ".join(lines)
    )


def write_scorecard(path: str | Path, document: dict) -> None:
    """Validate, then write. A half-written scorecard must not exist on disk."""
    validate_scorecard(document)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def _tactic_outcomes(rollouts: list[RolloutMetrics]) -> dict[str, TacticOutcome]:
    merged: dict[str, TacticOutcome] = {}
    for metrics in rollouts:
        for tactic, outcome in metrics.per_tactic.items():
            entry = merged.setdefault(tactic, TacticOutcome())
            entry.events_total += outcome.events_total
            entry.credit += outcome.credit
            entry.steps_total += outcome.steps_total
            entry.steps_covered += outcome.steps_covered
    return merged


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _interval_or_none(interval: Interval | None) -> dict[str, float] | None:
    return interval.as_dict() if interval is not None else None


def _episode_payload(
    bundle: RunBundle,
    episode_id: str,
    rollouts: list[RolloutMetrics],
    gt: GroundTruth,
) -> dict:
    episode = bundle.episode(episode_id)
    tactics = list(dict.fromkeys(step.tactic for step in gt.steps))
    return {
        "episode_id": episode_id,
        "ground_truth": {
            "malicious_events": len(gt.malicious_event_ids),
            "attack_steps": len(gt.steps),
            "tactics": tactics,
        },
        "flagged_events": sum(len(rollout.flags) for rollout in episode.rollouts),
        "rollout_scores": [
            {
                "seed": metrics.seed,
                "recall_graded": metrics.recall_graded,
                "recall_strict": metrics.recall_strict,
                "attack_step_coverage": metrics.attack_step_coverage,
            }
            for metrics in rollouts
        ],
        "per_rollout_metrics": [
            {
                "seed": metrics.seed,
                "evidence": {
                    "findings": metrics.evidence.findings,
                    "with_pointer": metrics.evidence.with_pointer,
                    "pointers": metrics.evidence.pointers,
                    "pointers_valid": metrics.evidence.pointers_valid,
                    "sufficient": metrics.evidence.sufficient,
                    "quality": metrics.evidence.quality,
                },
                "cost": {
                    "usd": metrics.cost.usd,
                    "tokens_in": metrics.cost.tokens_in,
                    "tokens_out": metrics.cost.tokens_out,
                    "tool_calls": metrics.cost.tool_calls,
                    "agent_turns": metrics.cost.agent_turns,
                    "wall_clock_s": metrics.cost.wall_clock_s,
                },
                "regret": metrics.regret,
                "diagnostics": metrics.diagnostics,
            }
            for metrics in rollouts
        ],
    }


def build_scorecard(
    bundle: RunBundle,
    ground_truth: dict[str, GroundTruth],
    generated_at: str | None = None,
) -> dict:
    """Score every episode and emit one validated scorecard."""
    scored: dict[str, list[RolloutMetrics]] = {}
    payloads: list[dict] = []

    for episode in bundle.episodes:
        if episode.episode_id not in ground_truth:
            raise BundleError(
                f"no ground truth loaded for episode {episode.episode_id!r}"
            )
        gt = ground_truth[episode.episode_id]
        rollouts = [
            score_rollout(bundle, episode, rollout, gt) for rollout in episode.rollouts
        ]
        scored[episode.episode_id] = rollouts
        payloads.append(_episode_payload(bundle, episode.episode_id, rollouts, gt))

    seed = bundle.rollouts.bootstrap_seed
    macro_metrics = {
        "recall_graded": "recall_graded",
        "recall_strict": "recall_strict",
        "attack_step_coverage": "attack_step_coverage",
    }

    per_episode: dict[str, dict[str, float]] = {key: {} for key in macro_metrics}
    quality_per_episode: dict[str, float] = {}
    cost_per_episode: dict[str, float] = {}
    regret_per_episode: dict[str, float] = {}

    for episode_id, rollouts in scored.items():
        for key, attribute in macro_metrics.items():
            value = episode_mean(rollouts, attribute)
            per_episode[key][episode_id] = 0.0 if value is None else value
        quality_per_episode[episode_id] = mean(
            [metrics.evidence.quality for metrics in rollouts]
        )
        cost_per_episode[episode_id] = mean([metrics.cost.usd for metrics in rollouts])
        regret_value = episode_mean(rollouts, "regret")
        if regret_value is not None:
            regret_per_episode[episode_id] = regret_value

    table: dict[str, Interval | None] = {
        key: macro_interval(values, seed) for key, values in per_episode.items()
    }
    table["evidence_quality"] = macro_interval(quality_per_episode, seed)
    table["cost_usd"] = macro_interval(cost_per_episode, seed)
    table["regret"] = (
        macro_interval(regret_per_episode, seed) if regret_per_episode else None
    )

    tactics = tactic_table(
        {episode_id: _tactic_outcomes(rollouts) for episode_id, rollouts in scored.items()}
    )
    leakage_checks = collect_checks(bundle, ground_truth)
    leakage_passed = {check["name"]: bool(check["passed"]) for check in leakage_checks}

    score, failures, _ = failed_bars(
        table, tactics, leakage_passed, episode_count=len(payloads)
    )

    scorecard = {
        "schema_version": SCHEMA_VERSION,
        "contract_version": CONTRACT_VERSION,
        "experiment_id": bundle.experiment_id,
        "suite": bundle.suite,
        "actions_scored": bundle.actions_scored,
        "dataset": {
            "name": bundle.dataset.name,
            "version": bundle.dataset.version,
            "manifest_sha256": bundle.dataset.manifest_sha256,
            "holdout_split_id": bundle.dataset.holdout_split_id,
        },
        "hunter": {
            "name": bundle.hunter.name,
            "config_sha256": bundle.hunter.config_sha256,
            "model": {
                "provider": bundle.hunter.provider,
                "name": bundle.hunter.model_name,
                "version": bundle.hunter.model_version,
            },
            "temperature": bundle.hunter.temperature,
        },
        "rollouts": {
            "k": bundle.rollouts.k,
            "seeds": list(bundle.rollouts.seeds),
            "bootstrap_seed": seed,
        },
        "budget": {
            "max_tool_calls": bundle.budget.max_tool_calls,
            "review_budget": bundle.budget.review_budget,
        },
        "episodes": payloads,
        "aggregate": {
            "episode_count": len(payloads),
            "macro": {
                "recall_graded": _interval_or_none(table["recall_graded"]),
                "recall_strict": _interval_or_none(table["recall_strict"]),
                "attack_step_coverage": _interval_or_none(table["attack_step_coverage"]),
                "evidence_quality": _interval_or_none(table["evidence_quality"]),
                "cost_usd": _interval_or_none(table["cost_usd"]),
                "regret": _interval_or_none(table["regret"]),
            },
            "per_tactic_recall": tactics,
            "score": score,
            "passed": not failures,
            "failed_bars": failures,
        },
        "audit": {
            "evaluator_version": EVALUATOR_VERSION,
            "generated_at": generated_at or _now(),
            "leakage_checks": leakage_checks,
            "notes": (
                "Suite O and Suite A are never pooled; this scorecard covers "
                f"'{bundle.suite}' only. Bar thresholds are provisional until "
                "R-20 (#26) freezes them."
            ),
        },
    }

    validate_scorecard(scorecard)
    return scorecard
