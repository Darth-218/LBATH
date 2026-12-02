"""Partial-credit ladder and assignment tests (method section 4)."""
from __future__ import annotations

import itertools
import random
import unittest
from datetime import datetime, timedelta, timezone

from lbath_eval.contract import CREDIT_CONTEXT, CREDIT_EXACT, CREDIT_TACTIC
from lbath_eval.credit import (
    GroundTruth,
    GtStep,
    Flag,
    assign_credit,
    max_weight_assignment,
    pair_credit,
)

BASE = datetime(2026, 6, 1, 10, 0, 0, tzinfo=timezone.utc)


def flag(event_id: str, host: str = "h1", offset_s: int = 0, tactic=None, record=None) -> Flag:
    return Flag(
        record_id=record or f"rec-{event_id}",
        event_id=event_id,
        host=host,
        timestamp=BASE + timedelta(seconds=offset_s),
        tactic=tactic,
    )


GT = GroundTruth(
    episode_id="e",
    malicious_event_ids=("m1", "m2"),
    steps=(
        GtStep(step_id="s1", tactic="Initial Access", event_ids=("m1",), context_event_ids=("ctx1",)),
        GtStep(step_id="s2", tactic="Credential Access", event_ids=("m2",)),
    ),
)

METADATA = {
    "m1": ("h1", BASE),
    "m2": ("h2", BASE + timedelta(minutes=10)),
}


class AssignmentTests(unittest.TestCase):
    def test_matches_bruteforce_optimum(self) -> None:
        rng = random.Random(7)
        ladder = [0.0, 0.25, 0.5, 1.0]
        for case in range(120):
            size = rng.choice([1, 2, 3, 4])
            weights = [[rng.choice(ladder) for _ in range(size)] for _ in range(size)]
            match = max_weight_assignment(weights)
            achieved = sum(weights[i][j] for i, j in enumerate(match) if j >= 0)

            best = max(
                sum(weights[i][perm[i]] for i in range(size))
                for perm in itertools.permutations(range(size))
            )
            with self.subTest(case=case, weights=weights):
                self.assertAlmostEqual(achieved, best, places=9)
                self.assertEqual(len({j for j in match if j >= 0}), len([j for j in match if j >= 0]))

    def test_rectangular_assignment_leaves_rows_unmatched(self) -> None:
        match = max_weight_assignment([[1.0, 0.0], [0.5, 0.0], [0.0, 0.0]])
        self.assertEqual(match[0], 0)
        self.assertEqual(match[1], -1)
        self.assertEqual(match[2], -1)

    def test_zero_matrix_produces_no_awards(self) -> None:
        self.assertEqual(max_weight_assignment([[0.0, 0.0], [0.0, 0.0]]), [-1, -1])


class LadderTests(unittest.TestCase):
    def test_exact_match_scores_one(self) -> None:
        credit, steps = pair_credit(flag("m1"), "m1", "h1", BASE, GT, 300)
        self.assertEqual(credit, CREDIT_EXACT)
        self.assertEqual(steps, ("s1",))

    def test_context_event_scores_half(self) -> None:
        credit, steps = pair_credit(flag("ctx1", offset_s=300), "m1", "h1", BASE, GT, 300)
        self.assertEqual(credit, CREDIT_CONTEXT)
        self.assertEqual(steps, ("s1",))

    def test_same_host_within_window_scores_half(self) -> None:
        credit, _ = pair_credit(flag("b1", offset_s=300), "m1", "h1", BASE, GT, 300)
        self.assertEqual(credit, CREDIT_CONTEXT)

    def test_same_host_outside_window_scores_nothing(self) -> None:
        credit, _ = pair_credit(flag("b1", offset_s=301), "m1", "h1", BASE, GT, 300)
        self.assertEqual(credit, 0.0)

    def test_different_host_outside_window_scores_nothing(self) -> None:
        credit, _ = pair_credit(flag("b9", host="h9", offset_s=5), "m1", "h1", BASE, GT, 300)
        self.assertEqual(credit, 0.0)

    def test_tactic_only_scores_quarter(self) -> None:
        credit, steps = pair_credit(
            flag("b9", host="h9", offset_s=5000, tactic="Credential Access"),
            "m2",
            "h2",
            METADATA["m2"][1],
            GT,
            300,
        )
        self.assertEqual(credit, CREDIT_TACTIC)
        self.assertEqual(steps, ("s2",))


class EpisodeScoringTests(unittest.TestCase):
    def test_one_gt_event_is_credited_once_by_its_best_flag(self) -> None:
        flags = [flag("m1"), flag("ctx1", offset_s=120)]
        result = assign_credit(flags, GT, METADATA, 300)
        # m1 exact, m2 uncredited.
        self.assertAlmostEqual(result.graded_recall, 0.5)
        self.assertEqual(result.covered_step_ids, {"s1"})
        self.assertEqual(len(result.awards), 1)
        self.assertEqual(result.awards[0].gt_event_id, "m1")

    def test_strict_and_graded_differ_for_coarse_localization(self) -> None:
        result = assign_credit([flag("b1", offset_s=60)], GT, METADATA, 300)
        self.assertEqual(result.strict_recall, 0.0)
        self.assertAlmostEqual(result.graded_recall, 0.25)
        self.assertEqual(result.covered_step_ids, {"s1"})

    def test_per_tactic_recall_uses_graded_credit(self) -> None:
        flags = [flag("m1"), flag("b2", host="h2", offset_s=9000, tactic="Credential Access")]
        result = assign_credit(flags, GT, METADATA, 300)
        self.assertAlmostEqual(result.tactic_recall["Initial Access"], 1.0)
        self.assertAlmostEqual(result.tactic_recall["Credential Access"], 0.25)

    def test_contested_flags_do_not_double_count(self) -> None:
        result = assign_credit([flag("m1"), flag("m1")], GT, METADATA, 300)
        self.assertAlmostEqual(result.graded_recall, 0.5)


if __name__ == "__main__":
    unittest.main()
