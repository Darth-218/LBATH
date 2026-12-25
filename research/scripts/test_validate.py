#!/usr/bin/env python3
"""Regression tests for the relation checks in validate.py (issue #1, finding F1).

Run directly (no packaging needed):

    python research/scripts/test_validate.py

These tests cover the acceptance criterion "validate.py fails on inconsistent
relation inverses". They exercise `validate.check_relations` in isolation, so
they do not need the on-disk corpus.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import validate  # noqa: E402  (path set above)


def papers_with(relations: dict[str, list[tuple[str, str]]]) -> dict:
    """Build the {id: paper} mapping check_relations expects."""
    return {
        paper_id: {
            "id": paper_id,
            "related": [{"id": target, "relation": relation} for target, relation in edges],
        }
        for paper_id, edges in relations.items()
    }


class RelationChecks(unittest.TestCase):
    def run_check(self, relations: dict[str, list[tuple[str, str]]]) -> validate.Report:
        papers = papers_with(relations)
        paths = {paper_id: Path(f"papers/{paper_id}.yaml") for paper_id in papers}
        report = validate.Report()
        validate.check_relations(papers, paths, report)
        return report

    def test_single_forward_relation_is_clean(self):
        report = self.run_check({"a": [("b", "extends")], "b": []})
        self.assertEqual(report.errors, [])
        self.assertEqual(report.warnings, [])

    def test_conflicting_symmetric_and_asymmetric_back_edge_errors(self):
        # F1: "contradicts" on one side and "extends" on the other disagree.
        report = self.run_check({
            "a": [("b", "contradicts")],
            "b": [("a", "extends")],
        })
        self.assertTrue(report.errors)
        self.assertTrue(any("conflicts" in message for _, message in report.errors))

    def test_asymmetric_declared_both_directions_errors(self):
        report = self.run_check({
            "a": [("b", "extends")],
            "b": [("a", "extends")],
        })
        self.assertTrue(report.errors)
        self.assertTrue(any("both directions" in message for _, message in report.errors))

    def test_symmetric_declared_both_directions_only_warns(self):
        report = self.run_check({
            "a": [("b", "same-authors")],
            "b": [("a", "same-authors")],
        })
        self.assertEqual(report.errors, [])
        self.assertTrue(report.warnings)

    def test_missing_target_errors(self):
        report = self.run_check({"a": [("ghost", "extends")]})
        self.assertTrue(report.errors)

    def test_self_reference_errors(self):
        report = self.run_check({"a": [("a", "extends")]})
        self.assertTrue(report.errors)

    def test_duplicate_relation_errors(self):
        report = self.run_check({"a": [("b", "extends"), ("b", "extends")], "b": []})
        self.assertTrue(any("duplicate" in message for _, message in report.errors))


if __name__ == "__main__":
    unittest.main(verbosity=2)
