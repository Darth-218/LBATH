"""Leakage checks (paper/method.md section 7).

Two of the four checks can be computed from the run bundle; the other two are
properties of how the run was executed, so the harness must attest to them and
the evaluator refuses to invent a verdict.

* `trace-grep` -- computed here: GT-only identifiers must not appear in
  retrieval queries or tool arguments. A query that contains a ground-truth
  event id means the hunter was reading the answer key.
* `mount`, `tool-schema`, `split-isolation` -- attested by the harness, because
  they describe the container, the tool surface, and the split manifest.

A failed check invalidates the run (section 7.4). The evaluator reports that
plainly instead of emitting a passing scorecard with a footnote.
"""
from __future__ import annotations

import re

from .bundle import RunBundle
from .contract import LEAKAGE_CHECKS
from .credit import GroundTruth


def check_trace_grep(bundle: RunBundle, ground_truth: dict[str, GroundTruth]) -> tuple[bool, str]:
    """Search everything the hunter *sent* for ground-truth-only identifiers."""
    hits: list[str] = []
    for episode in bundle.episodes:
        gt = ground_truth[episode.episode_id]
        identifiers = set(gt.malicious_event_ids)
        identifiers.update(step.step_id for step in gt.steps)
        for rollout in episode.rollouts:
            for query in rollout.retrieval.trace:
                # Identifier-boundary match: "m1" must not fire inside "m10"
                # or inside an ordinary word.
                leaked = sorted(
                    identifier
                    for identifier in identifiers
                    if re.search(
                        rf"(?<![A-Za-z0-9_-]){re.escape(identifier)}(?![A-Za-z0-9_-])",
                        query.query,
                    )
                )
                if leaked:
                    hits.append(
                        f"{episode.episode_id}/seed {rollout.seed}: query "
                        f"{query.query[:80]!r} contains {leaked[:3]}"
                    )

    if hits:
        return False, "; ".join(hits[:3]) + (f" (+{len(hits) - 3} more)" if len(hits) > 3 else "")
    return True, "no ground-truth identifiers appeared in retrieval queries"


def collect_checks(
    bundle: RunBundle,
    ground_truth: dict[str, GroundTruth],
) -> list[dict[str, object]]:
    """All four checks, in contract order, with the two computed ones filled in."""
    attested = {attestation.name: attestation for attestation in bundle.leakage}
    missing = [name for name in LEAKAGE_CHECKS if name not in attested and name != "trace-grep"]
    if missing:
        raise ValueError(
            "the bundle must attest the checks the evaluator cannot compute: "
            + ", ".join(missing)
        )

    grep_passed, grep_detail = check_trace_grep(bundle, ground_truth)
    checks: list[dict[str, object]] = []
    for name in LEAKAGE_CHECKS:
        if name == "trace-grep":
            checks.append({"name": name, "passed": grep_passed, "detail": grep_detail})
            continue
        attestation = attested[name]
        checks.append(
            {
                "name": name,
                "passed": attestation.passed,
                "detail": attestation.detail,
            }
        )
    return checks
