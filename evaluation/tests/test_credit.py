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

# Two malicious events that share host and time: the case where a duplicate flag
# can reach a *second* event without doing any extra work.
TWIN_GT = GroundTruth(
    episode_id="twin",
    malicious_event_ids=("m1", "m2"),
    steps=(
        GtStep(step_id="s1", tactic="Initial Access", event_ids=("m1",)),
        GtStep(step_id="s2", tactic="Credential Access", event_ids=("m2",)),
    ),
)
TWIN_METADATA = {"m1": ("h1", BASE), "m2": ("h1", BASE)}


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

    def test_context_event_never_falls_through_to_the_host_window(self) -> None:
        # `ctx1` owns step s1 only. Here it happens to sit on m2's host at m2's
        # time, so a fall-through to the same-host rule would hand it 0.50 for a
        # step it does not localize.
        credit, steps = pair_credit(
            flag("ctx1", host="h2", offset_s=600), "m2", "h2", BASE + timedelta(minutes=10), GT, 300
        )
        self.assertEqual(credit, 0.0)
        self.assertEqual(steps, ())

    def test_context_event_still_credits_its_own_step(self) -> None:
        credit, steps = pair_credit(flag("ctx1", offset_s=300), "m1", "h1", BASE, GT, 300)
        self.assertEqual(credit, CREDIT_CONTEXT)
        self.assertEqual(steps, ("s1",))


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

    def test_a_duplicated_flag_cannot_buy_credit_for_another_event(self) -> None:
        # m1 and m2 share host and time, so two copies of the m1 flag can be
        # matched to m1 and m2 separately: 1.5/2 = 0.75 without collapsing.
        flags = [flag("m1", record="rec-dup"), flag("m1", record="rec-dup")]
        result = assign_credit(flags, TWIN_GT, TWIN_METADATA, 300)
        self.assertAlmostEqual(result.graded_recall, 0.5)
        self.assertEqual(len(result.awards), 1)
        self.assertEqual(result.awards[0].gt_event_id, "m1")

    def test_two_records_of_one_event_are_one_flag(self) -> None:
        # Raw and normalized records of the same telemetry event are two
        # citations of one observation, not two observations.
        flags = [flag("m1", record="rec-raw"), flag("m1", record="rec-norm")]
        result = assign_credit(flags, TWIN_GT, TWIN_METADATA, 300)
        self.assertAlmostEqual(result.graded_recall, 0.5)
        self.assertEqual(len(result.awards), 1)

    def test_context_flag_and_exact_flag_together_do_not_cover_a_second_event(self) -> None:
        flags = [flag("m1"), flag("ctx1", host="h2", offset_s=600)]
        result = assign_credit(flags, GT, METADATA, 300)
        self.assertAlmostEqual(result.graded_recall, 0.5)
        self.assertEqual(result.covered_step_ids, {"s1"})


if __name__ == "__main__":
    unittest.main()
