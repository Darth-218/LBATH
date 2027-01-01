#!/usr/bin/env python3
"""Tests for the replication catalog and protocol validator."""
from __future__ import annotations

import copy
import io
import json
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import yaml

SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import validate  # noqa: E402


def experiment(exp_id: str = "demo-experiment") -> dict:
    return {
        "id": exp_id,
        "name": "Demo experiment",
        "locator": "research/papers/arxiv-0000.00001.yaml:evaluation.reported_results",
        "datasets": ["Demo dataset"],
        "metrics": ["accuracy"],
        "reported": [
            {
                "metric": "accuracy",
                "value": "90%",
                "locator": "research/papers/arxiv-0000.00001.yaml:evaluation.reported_results",
            }
        ],
        "resources": {
            "code": "https://example.invalid/code",
            "data": "public fixture",
            "model": "deterministic stub",
        },
        "feasibility": "direct",
        "status": "cataloged",
    }


def catalog() -> dict:
    return {
        "schema_version": 1,
        "papers": [
            {
                "paper_id": "arxiv-0000.00001",
                "feasibility": "direct",
                "status": "cataloged",
                "rationale": "Replicable demo paper.",
                "experiments": [experiment()],
            },
            {
                "paper_id": "todo-demo-survey",
                "feasibility": "not-replicable",
                "status": "not-replicable",
                "rationale": "Survey with no original experiment.",
                "experiments": [],
            },
        ],
    }


class CatalogChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads((validate.REPLICATION / "schema.json").read_text(encoding="utf-8"))

    def run_check(self, data: dict, research_ids: dict[str, Path] | None = None):
        if research_ids is None:
            research_ids = {
                "arxiv-0000.00001": Path("papers/arxiv-0000.00001.yaml"),
                "todo-demo-survey": Path("papers/todo-demo-survey.yaml"),
            }
        report = validate.Report()
        with tempfile.TemporaryDirectory() as tmp:
            counts = validate.validate_catalog_data(
                data, self.schema, research_ids, Path(tmp), report
            )
        return report, counts

    def test_valid_catalog_passes(self):
        report, counts = self.run_check(catalog())
        self.assertEqual(report.errors, [])
        self.assertEqual(counts, (2, 1))

    def test_missing_research_paper_errors(self):
        research_ids = {
            "arxiv-0000.00001": Path("a.yaml"),
            "todo-demo-survey": Path("b.yaml"),
            "arxiv-0000.00002": Path("c.yaml"),
        }
        report, _ = self.run_check(catalog(), research_ids)
        self.assertTrue(any("missing catalog entry" in message for _, message in report.errors))

    def test_unknown_paper_id_errors(self):
        data = catalog()
        data["papers"][1]["paper_id"] = "todo-unknown"
        report, _ = self.run_check(data)
        self.assertTrue(any("no matching research/papers entry" in message for _, message in report.errors))

    def test_duplicate_experiment_id_errors(self):
        data = catalog()
        second = copy.deepcopy(data["papers"][0])
        second["paper_id"] = "todo-demo-survey"
        data["papers"][1] = second
        report, _ = self.run_check(data)
        self.assertTrue(any("duplicate experiment id" in message for _, message in report.errors))

    def test_not_replicable_status_consistency_errors(self):
        data = catalog()
        data["papers"][1]["status"] = "cataloged"
        report, _ = self.run_check(data)
        self.assertTrue(any("not-replicable paper" in message for _, message in report.errors))

    def test_replicable_paper_requires_experiments(self):
        data = catalog()
        data["papers"][0]["experiments"] = []
        report, _ = self.run_check(data)
        self.assertTrue(any("must list at least one experiment" in message for _, message in report.errors))

    def test_protocol_path_must_match_stem(self):
        data = catalog()
        data["papers"][0]["experiments"][0]["protocol"] = "other/experiments/demo/protocol.yaml"
        report, _ = self.run_check(data)
        self.assertTrue(any("must start with arxiv-0000.00001/" in message for _, message in report.errors))

    def test_protocol_template_is_schema_valid(self):
        template_path = validate.REPLICATION / "templates" / "protocol.yaml"
        data = yaml.safe_load(template_path.read_text(encoding="utf-8"))
        report = validate.Report()
        validate.validate_protocol(data, self.schema, template_path, report)
        self.assertEqual(report.errors, [])

    def test_protocol_mismatch_errors(self):
        template_path = validate.REPLICATION / "templates" / "protocol.yaml"
        data = yaml.safe_load(template_path.read_text(encoding="utf-8"))
        report = validate.Report()
        validate.validate_protocol(
            data,
            self.schema,
            template_path,
            report,
            expected_paper_id="arxiv-0000.00001",
            experiment_ids={"other-experiment"},
        )
        self.assertTrue(any("does not match" in message for _, message in report.errors))
        self.assertTrue(any("not in the catalog" in message for _, message in report.errors))

    def test_protocol_results_path_must_exist_and_match_stem(self):
        protocol_path = (
            validate.REPLICATION
            / "arxiv-2409.02572"
            / "experiments"
            / "gendfir-synthetic-timelines"
            / "protocol.yaml"
        )
        data = yaml.safe_load(protocol_path.read_text(encoding="utf-8"))
        data["results"]["path"] = "arxiv-2409.02572/experiments/missing/results/status.json"
        report = validate.Report()
        validate.validate_protocol(
            data,
            self.schema,
            protocol_path,
            report,
            replication_dir=validate.REPLICATION,
            stem="arxiv-2409.02572",
        )
        self.assertTrue(any("does not exist" in message for _, message in report.errors))

    def test_repository_final_dispositions_and_synthesis(self):
        catalog_data = yaml.safe_load(
            (validate.REPLICATION / "catalog.yaml").read_text(encoding="utf-8")
        )
        papers = catalog_data["papers"]
        self.assertEqual(len(papers), 17)
        for paper in papers:
            self.assertNotEqual(paper["status"], "cataloged", paper["paper_id"])
            for exp in paper["experiments"]:
                self.assertNotEqual(exp["status"], "cataloged", exp["id"])
            if paper["feasibility"] == "not-replicable":
                continue
            has_reference = any(
                "protocol" in exp or "results" in exp for exp in paper["experiments"]
            )
            if not has_reference:
                self.assertEqual(paper["status"], "blocked", paper["paper_id"])
                self.assertTrue(paper["rationale"].strip(), paper["paper_id"])

        synthesis = (validate.REPLICATION / "SYNTHESIS.md").read_text(encoding="utf-8")
        for paper in papers:
            self.assertIn(f"`{paper['paper_id']}`", synthesis)

        for target in re.findall(r"\]\(([^)]+)\)", synthesis):
            if target.startswith(("http://", "https://", "#")):
                continue
            path = (validate.REPLICATION / target.split("#", 1)[0]).resolve()
            self.assertTrue(path.exists(), f"missing synthesis link target: {target}")

    def test_repository_catalog_is_valid(self):
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = validate.check()
        self.assertEqual(code, 0, err.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
