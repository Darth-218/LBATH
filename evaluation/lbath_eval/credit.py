"""Partial-credit assignment (paper/method.md section 4).

The ladder awards credit to a *pair* of (flag, ground-truth event), and then a
maximum-weight one-to-one assignment decides which flag earns credit for which
event. Two rules in the contract make that a matching problem rather than a
counting problem:

* each GT event is credited at most once, by its highest-credit flag;
* a flag may be credited to at most one GT event or step.

Greedy attribution would break both rules on ties and on contested events, so
the assignment is solved exactly with the Hungarian algorithm. The result is
deterministic: fixed input order, fixed weights, no iteration over sets.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from .contract import CREDIT_CONTEXT, CREDIT_EXACT, CREDIT_NONE, CREDIT_TACTIC

INF = float("inf")


@dataclass(frozen=True)
class GtStep:
    """One ordered ATT&CK step in the ground-truth chain."""

    step_id: str
    tactic: str
    event_ids: tuple[str, ...] = ()
    context_event_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class GroundTruth:
    """Hidden answer for one episode.

    Deliberately contains identifiers only. Host and timestamp metadata are
    resolved from the frozen evidence snapshot, so a hunter cannot influence
    the metadata used to score it.
    """

    episode_id: str
    malicious_event_ids: tuple[str, ...]
    steps: tuple[GtStep, ...] = ()

    def event_count(self) -> int:
        return len(self.malicious_event_ids)

    def step_of_event(self, event_id: str) -> GtStep | None:
        for step in self.steps:
            if event_id in step.event_ids:
                return step
        return None

    def tactic_step(self, tactic: str | None) -> GtStep | None:
        if not tactic:
            return None
        for step in self.steps:
            if step.tactic == tactic:
                return step
        return None

    def context_steps(self, event_id: str) -> tuple[GtStep, ...]:
        return tuple(s for s in self.steps if event_id in s.context_event_ids)


@dataclass(frozen=True)
class Flag:
    """A flagged event, already resolved against the evidence snapshot."""

    record_id: str
    event_id: str
    host: str | None
    timestamp: datetime | None
    tactic: str | None = None
    confidence: float | None = None


@dataclass(frozen=True)
class Award:
    flag_index: int
    gt_event_id: str
    credit: float
    step_ids: tuple[str, ...]


@dataclass
class CreditResult:
    awards: list[Award] = field(default_factory=list)
    credits: dict[str, float] = field(default_factory=dict)
    covered_step_ids: set[str] = field(default_factory=set)
    graded_recall: float = 0.0
    strict_recall: float = 0.0
    tactic_recall: dict[str, float] = field(default_factory=dict)


def _hungarian(cost: list[list[float]]) -> list[int]:
    """Min-cost perfect assignment on a square matrix.

    Classic O(n^3) potentials implementation (e-maxx form). Returns
    `match[row] = column`. Kept in-tree so the evaluator has no numeric
    dependency for the one algorithm that must be exactly right.
    """
    n = len(cost)
    if n == 0:
        return []
    u = [0.0] * (n + 1)
    v = [0.0] * (n + 1)
    p = [0] * (n + 1)
    way = [0] * (n + 1)

    for i in range(1, n + 1):
        p[0] = i
        j0 = 0
        minv = [INF] * (n + 1)
        used = [False] * (n + 1)
        while True:
            used[j0] = True
            i0 = p[j0]
            delta = INF
            j1 = 0
            for j in range(1, n + 1):
                if used[j]:
                    continue
                cur = cost[i0 - 1][j - 1] - u[i0] - v[j]
                if cur < minv[j]:
                    minv[j] = cur
                    way[j] = j0
                if minv[j] < delta:
                    delta = minv[j]
                    j1 = j
            for j in range(n + 1):
                if used[j]:
                    u[p[j]] += delta
                    v[j] -= delta
                else:
                    minv[j] -= delta
            j0 = j1
            if p[j0] == 0:
                break
        while True:
            j1 = way[j0]
            p[j0] = p[j1]
            j0 = j1
            if j0 == 0:
                break

    match = [-1] * n
    for j in range(1, n + 1):
        if p[j] != 0:
            match[p[j] - 1] = j - 1
    return match


def max_weight_assignment(weights: list[list[float]]) -> list[int]:
    """Return the maximum-weight one-to-one assignment.

    `weights[i][j]` is the credit of pairing row `i` with column `j`.
    Unmatched rows and columns are reported as `-1`. Rectangular matrices are
    padded with zero-weight cells, so a row is never forced into a bad pair.
    """
    rows = len(weights)
    cols = len(weights[0]) if rows else 0
    if rows == 0 or cols == 0:
        return [-1] * rows

    size = max(rows, cols)
    peak = max((w for row in weights for w in row), default=0.0)
    # Dummy cells cost `peak`, i.e. they are worth zero credit in a
    # min-cost formulation where a real cell costs `peak - weight`.
    matrix = [[peak for _ in range(size)] for _ in range(size)]
    for i in range(rows):
        for j in range(cols):
            matrix[i][j] = peak - weights[i][j]

    match = _hungarian(matrix)
    # A zero-weight pairing is not an award. Padding cells always cost `peak`,
    # which a real zero-weight cell also costs, so the optimum can pair them
    # arbitrarily; filter by the real weight, not by the padded index.
    return [
        j if j < cols and weights[i][j] > 0 else -1
        for i, j in enumerate(match[:rows])
    ]


def pair_credit(
    flag: Flag,
    gt_event_id: str,
    gt_event_host: str | None,
    gt_event_timestamp: datetime | None,
    gt: GroundTruth,
    tolerance_s: int,
) -> tuple[float, tuple[str, ...]]:
    """Credit for pairing one flag with one GT event, plus the steps it covers.

    The order of tests is the ladder's order: exact, then coarse localization,
    then tactic-only. A flag is never credited twice for one event.
    """
    step = gt.step_of_event(gt_event_id)

    if flag.event_id == gt_event_id:
        return CREDIT_EXACT, (step.step_id,) if step else ()

    if flag.event_id:
        # A context event belongs to specific steps: it localizes those steps
        # and nothing else. Without this test one context flag would earn 0.50
        # against every malicious event in the episode, and with the fall-through
        # below it could still earn 0.50 for a step it does not own whenever it
        # happened to share that step's host and time.
        contexts = gt.context_steps(flag.event_id)
        if contexts:
            if step is not None and step.step_id in {
                context.step_id for context in contexts
            }:
                return CREDIT_CONTEXT, (step.step_id,)
            return CREDIT_NONE, ()

    if (
        flag.host
        and gt_event_host
        and flag.host == gt_event_host
        and flag.timestamp is not None
        and gt_event_timestamp is not None
    ):
        delta = abs((flag.timestamp - gt_event_timestamp).total_seconds())
        if delta <= tolerance_s:
            return CREDIT_CONTEXT, (step.step_id,) if step else ()

    if flag.tactic and step is not None and flag.tactic == step.tactic:
        return CREDIT_TACTIC, (step.step_id,)

    return CREDIT_NONE, ()


def distinct_flags(flags: list[Flag]) -> list[Flag]:
    """Collapse flags that cite the same observation.

    Credit is attached to *events*, so a repeated flag must not consume two GT
    events: with two malicious events sharing a host and a timestamp, two copies
    of one flag would otherwise be matched to both and buy 0.50 for an event the
    hunter never localized. Two records of the same event (raw and normalized)
    are one observation for the same reason; the first flag wins. Metrics use
    this same list for diagnostics and budget ranking, so a repeated flag cannot
    inflate them either.
    """
    seen: set[tuple[str, str]] = set()
    distinct: list[Flag] = []
    for flag in flags:
        key = ("event", flag.event_id) if flag.event_id else ("record", flag.record_id)
        if key in seen:
            continue
        seen.add(key)
        distinct.append(flag)
    return distinct


def assign_credit(
    flags: list[Flag],
    gt: GroundTruth,
    evidence_by_event: dict[str, tuple[str | None, datetime | None]],
    tolerance_s: int,
) -> CreditResult:
    """Score one rollout's flags against one episode's ground truth."""
    flags = distinct_flags(flags)
    gt_ids = list(gt.malicious_event_ids)
    weights = [[0.0] * len(gt_ids) for _ in flags]
    step_lookup: dict[tuple[int, int], tuple[str, ...]] = {}

    for i, flag in enumerate(flags):
        for j, gt_id in enumerate(gt_ids):
            host, timestamp = evidence_by_event.get(gt_id, (None, None))
            credit, step_ids = pair_credit(
                flag, gt_id, host, timestamp, gt, tolerance_s
            )
            if credit > 0:
                weights[i][j] = credit
                step_lookup[(i, j)] = step_ids

    result = CreditResult()
    if gt_ids:
        match = max_weight_assignment(weights)
    else:
        match = [-1] * len(flags)

    total = 0.0
    for i, j in enumerate(match):
        if j < 0 or weights[i][j] <= 0:
            continue
        gt_id = gt_ids[j]
        credit = weights[i][j]
        total += credit
        result.credits[gt_id] = credit
        step_ids = step_lookup[(i, j)]
        result.covered_step_ids.update(step_ids)
        result.awards.append(Award(i, gt_id, credit, step_ids))

    # A tactic-only award can name a step that is already covered; the set
    # above already deduplicates it.

    m = len(gt_ids)
    result.graded_recall = total / m if m else 0.0
    exact = {f.event_id for f in flags}
    result.strict_recall = (
        len(exact & set(gt_ids)) / m if m else 0.0
    )

    per_tactic_total: dict[str, int] = {}
    per_tactic_credit: dict[str, float] = {}
    for step in gt.steps:
        if not step.event_ids:
            continue
        per_tactic_total[step.tactic] = per_tactic_total.get(step.tactic, 0) + len(
            step.event_ids
        )
    for gt_id, credit in result.credits.items():
        step = gt.step_of_event(gt_id)
        if step is not None:
            per_tactic_credit[step.tactic] = (
                per_tactic_credit.get(step.tactic, 0.0) + credit
            )
    result.tactic_recall = {
        tactic: per_tactic_credit.get(tactic, 0.0) / total_events
        for tactic, total_events in per_tactic_total.items()
    }
    return result
