"""Aggregation, intervals, and passing bars (method sections 5 and 8).

The headline aggregates are macro-averages over episodes: an episode with 400
events must not outweigh one with 4. Intervals are percentile bootstraps over
episodes, not over events, and the bootstrap seed travels with the run so the
interval is reproducible.

The one exception is the per-tactic table: its `recall` is pooled over
episode-rollouts, not macro-averaged, because the section 8 bar applies to the
pooled quantity and because pooling keeps `steps_total`/`steps_covered` exact
integers. That choice is written down in `evaluation/README.md` decision 4 and
pinned by `tests/test_pipeline.py::TacticTableTests`.
"""
from __future__ import annotations

import random
from dataclasses import dataclass

from .contract import BARS, BOOTSTRAP_RESAMPLES, CONFIDENCE
from .metrics import RolloutMetrics, TacticOutcome


@dataclass(frozen=True)
class Interval:
    mean: float
    ci95_low: float
    ci95_high: float

    def as_dict(self) -> dict[str, float]:
        return {
            "mean": self.mean,
            "ci95_low": self.ci95_low,
            "ci95_high": self.ci95_high,
        }


def mean(values: list[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def bootstrap_interval(
    values: list[float],
    seed: int,
    resamples: int = BOOTSTRAP_RESAMPLES,
    confidence: float = CONFIDENCE,
) -> Interval:
    """Percentile bootstrap over episodes.

    With a single episode the interval collapses to the point estimate rather
    than inventing variance: the honest reading of a one-episode run is that
    nothing is established.
    """
    if not values:
        return Interval(0.0, 0.0, 0.0)
    point = mean(values)
    if len(values) == 1:
        return Interval(point, point, point)

    rng = random.Random(seed)
    n = len(values)
    samples = sorted(
        mean([values[rng.randrange(n)] for _ in range(n)]) for _ in range(resamples)
    )
    alpha = (1.0 - confidence) / 2.0
    low_index = int(alpha * resamples)
    high_index = min(resamples - 1, int((1.0 - alpha) * resamples))
    return Interval(point, samples[low_index], samples[high_index])


def episode_mean(rollouts: list[RolloutMetrics], attribute: str) -> float | None:
    """Mean of one metric over an episode's rollouts (method section 5).

    `None` propagates only for metrics that are undefined for the whole run
    (regret on a read-only suite); it is never turned into zero.
    """
    values = [getattr(rollout, attribute) for rollout in rollouts]
    if any(value is None for value in values):
        return None
    return mean([float(value) for value in values])


def macro_interval(
    per_episode: dict[str, float],
    seed: int,
) -> Interval:
    ordered = [per_episode[key] for key in sorted(per_episode)]
    return bootstrap_interval(ordered, seed)


def tactic_table(
    per_episode: dict[str, dict[str, TacticOutcome]],
) -> list[dict[str, float | int | str]]:
    """Per-tactic coverage and graded recall, pooled over episode-rollouts.

    `steps_total` / `steps_covered` are (step x rollout) opportunities, so
    `recall` -- graded event recall for the tactic, the quantity the bar in
    section 8 is applied to -- is a separate number in the same entry. Pooling
    keeps both integers exact; the macro-average that a table headline uses is
    computed separately.
    """
    pooled: dict[str, TacticOutcome] = {}
    for outcomes in per_episode.values():
        for tactic, outcome in outcomes.items():
            entry = pooled.setdefault(tactic, TacticOutcome())
            entry.events_total += outcome.events_total
            entry.credit += outcome.credit
            entry.steps_total += outcome.steps_total
            entry.steps_covered += outcome.steps_covered

    rows = []
    for tactic in sorted(pooled):
        outcome = pooled[tactic]
        recall = outcome.credit / outcome.events_total if outcome.events_total else 0.0
        rows.append(
            {
                "tactic": tactic,
                "steps_total": outcome.steps_total,
                "steps_covered": outcome.steps_covered,
                "recall": round(recall, 10),
            }
        )
    return rows


def composite(recall_graded: float, attack_step_coverage: float, quality: float) -> float:
    """The scorecard's single summary number (method section 11).

    Fixed weights so no experiment can pick a weighting that hides a failure,
    and the components are always reported next to it.
    """
    return (recall_graded + attack_step_coverage + quality) / 3.0


def failed_bars(
    tabled: dict[str, Interval | None],
    tactics: list[dict[str, float | int | str]],
    leakage: dict[str, bool],
    bars: dict[str, float] | None = None,
    episode_count: int | None = None,
) -> tuple[float, list[str], float]:
    """Return (composite score, failed bars, recall lower bound).

    A bar is cleared only by the interval's *lower* bound (method section 5),
    so a mean above the bar with an interval straddling it fails. A run with
    fewer than two episodes has a degenerate interval (`ci95_low == ci95_high`),
    which would clear every bar on its own; it is reported as a failed bar here
    rather than left to the reader of the interval.
    """
    thresholds = dict(BARS)
    if bars:
        thresholds.update(bars)

    failures: list[str] = []
    if episode_count is not None and episode_count < 2:
        failures.append(
            f"fewer than two episodes ({episode_count}): the bootstrap interval is a "
            "point estimate, so no bar can be cleared"
        )

    graded = tabled.get("recall_graded")
    if graded is None or graded.ci95_low < thresholds["recall_graded"]:
        failures.append(
            f"overall graded recall CI lower bound < {thresholds['recall_graded']:.2f}"
        )

    quality = tabled.get("evidence_quality")
    if quality is None or quality.ci95_low < thresholds["evidence_quality"]:
        failures.append(
            f"evidence quality CI lower bound < {thresholds['evidence_quality']:.2f}"
        )

    for row in tactics:
        if float(row["recall"]) < thresholds["per_tactic_recall"]:
            failures.append(
                f"per-tactic recall < {thresholds['per_tactic_recall']:.2f}: "
                f"{row['tactic']} ({float(row['recall']):.2f})"
            )

    for name, passed in leakage.items():
        if not passed:
            failures.append(f"leakage check failed: {name}")

    score_values = [
        graded.mean if graded else 0.0,
        (tabled.get("attack_step_coverage") or Interval(0.0, 0.0, 0.0)).mean,
        quality.mean if quality else 0.0,
    ]
    score = composite(*score_values)
    return score, failures, graded.ci95_low if graded else 0.0
