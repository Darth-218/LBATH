"""Per-rollout metrics (paper/method.md section 3).

One rollout in, one set of scored values out. Every rule the contract makes
about *how* a number is formed (partial credit, per-tactic breakdown, evidence
quality, regret) lives here; how rollout scores are combined lives in
`aggregate.py`.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .bundle import Cost, Episode, Rollout, RunBundle
from .credit import Flag as CreditFlag
from .credit import GroundTruth, assign_credit, distinct_flags


@dataclass
class TacticOutcome:
    """Coverage and graded recall for one tactic in one rollout."""

    events_total: int = 0
    credit: float = 0.0
    steps_total: int = 0
    steps_covered: int = 0


@dataclass(frozen=True)
class EvidenceCounts:
    findings: int
    with_pointer: int
    pointers: int
    pointers_valid: int
    sufficient: int
    quality: float


@dataclass
class RolloutMetrics:
    seed: int
    recall_graded: float
    recall_strict: float
    attack_step_coverage: float
    covered_steps: int
    steps: int
    evidence: EvidenceCounts
    cost: Cost
    regret: float | None
    diagnostics: dict[str, float | int | None] = field(default_factory=dict)
    per_tactic: dict[str, TacticOutcome] = field(default_factory=dict)
    flags: int = 0


def _resolve_flags(bundle: RunBundle, rollout: Rollout) -> list[CreditFlag]:
    resolved = []
    for flag in rollout.flags:
        record = bundle.evidence.records[flag.record_id]
        resolved.append(
            CreditFlag(
                record_id=flag.record_id,
                event_id=record.event_id,
                host=record.host,
                timestamp=record.timestamp,
                tactic=flag.tactic,
                confidence=flag.confidence,
            )
        )
    return resolved


def _evidence_counts(rollout: Rollout, bundle: RunBundle) -> EvidenceCounts:
    findings = rollout.findings
    with_pointer = 0
    pointers = 0
    valid = 0
    sufficient = 0

    for finding in findings:
        # Deduplicate inside a finding: repeating the same record four times
        # must not buy validity credit.
        cited = list(dict.fromkeys(finding.evidence))
        if cited:
            with_pointer += 1
        pointers += len(cited)
        valid += sum(1 for pointer in cited if pointer in bundle.evidence.records)
        if finding.sufficient:
            sufficient += 1

    n = len(findings)
    presence = with_pointer / n if n else 0.0
    validity = valid / pointers if pointers else 0.0
    sufficiency = sufficient / n if n else 0.0
    quality = (presence + validity + sufficiency) / 3 if n else 0.0

    return EvidenceCounts(
        findings=n,
        with_pointer=with_pointer,
        pointers=pointers,
        pointers_valid=valid,
        sufficient=sufficient,
        quality=quality,
    )


def score_rollout(
    bundle: RunBundle,
    episode: Episode,
    rollout: Rollout,
    gt: GroundTruth,
) -> RolloutMetrics:
    """Score one rollout of one episode."""
    # Diagnostics and budget ranking use the same distinct-flag list as credit
    # assignment: a repeated flag must not inflate precision or consume review
    # budget slots.
    flags = distinct_flags(_resolve_flags(bundle, rollout))
    evidence_metadata = bundle.evidence.by_event_metadata()
    tolerance_s = bundle.dataset.tolerance_s

    credit = assign_credit(flags, gt, evidence_metadata, tolerance_s)

    steps = len(gt.steps)
    coverage = len(credit.covered_step_ids) / steps if steps else 0.0

    per_tactic: dict[str, TacticOutcome] = {}
    for step in gt.steps:
        outcome = per_tactic.setdefault(step.tactic, TacticOutcome())
        outcome.steps_total += 1
        if step.step_id in credit.covered_step_ids:
            outcome.steps_covered += 1
        outcome.events_total += len(step.event_ids)
        outcome.credit += sum(
            value for event_id, value in credit.credits.items()
            if event_id in step.event_ids
        )

    # Diagnostics (never headline, method section 3.6).
    exact_hits = {flag.event_id for flag in flags} & set(gt.malicious_event_ids)
    precision = len(exact_hits) / len(flags) if flags else None
    strict = credit.strict_recall
    f1 = (
        2 * precision * strict / (precision + strict)
        if precision is not None and (precision + strict) > 0
        else None
    )

    budget = bundle.budget.review_budget
    # Rank by the hunter's own confidence, then keep the first B (method 3.6).
    order = sorted(
        range(len(flags)),
        key=lambda i: (
            flags[i].confidence if flags[i].confidence is not None else 0.0
        ),
        reverse=True,
    )
    ranked = [flags[i] for i in order]
    within_budget = ranked[:budget]
    precision_at_budget = (
        assign_credit(within_budget, gt, evidence_metadata, tolerance_s).graded_recall
        if ranked
        else None
    )

    regret: float | None = None
    if bundle.actions_scored:
        if bundle.cost_matrix is None:  # guarded by the loader
            raise ValueError("actions_scored without a cost matrix")
        matrix = bundle.cost_matrix
        malicious = set(gt.malicious_event_ids)
        exact_detected = {
            bundle.evidence.records[flag.record_id].event_id
            for flag in rollout.flags
        } & malicious
        missed = len(malicious) - len(exact_detected)
        benign_actions = sum(
            1 for action in rollout.actions if action.target_event_id not in malicious
        )
        regret = (
            matrix["c_false_negative"] * missed
            + matrix["c_false_positive"] * benign_actions
            + matrix["c_action"] * len(rollout.actions)
        )

    diagnostics = {
        "precision": precision,
        "f1": f1,
        "flags_per_episode": len(flags),
        "first_hit_latency_s": rollout.first_hit_latency_s,
        "queries": rollout.retrieval.queries,
        "precision_at_budget": precision_at_budget,
    }

    return RolloutMetrics(
        seed=rollout.seed,
        recall_graded=credit.graded_recall,
        recall_strict=credit.strict_recall,
        attack_step_coverage=coverage,
        covered_steps=len(credit.covered_step_ids),
        steps=steps,
        evidence=_evidence_counts(rollout, bundle),
        cost=rollout.cost,
        regret=regret,
        diagnostics=diagnostics,
        per_tactic=per_tactic,
        flags=len(flags),
    )
