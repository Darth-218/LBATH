#!/usr/bin/env python3
"""Validate the replication catalog, protocols, and folder coverage."""
from __future__ import annotations

import json
import sys
from pathlib import Path

try:
    import yaml
    from jsonschema import Draft202012Validator, FormatChecker
except ImportError as exc:
    sys.exit(
        f"missing dependency: {exc.name}\n"
        "install with: pip install -r research/requirements.txt"
    )

REPLICATION = Path(__file__).resolve().parent.parent
ROOT = REPLICATION.parent
RESERVED_DIRS = {"scripts", "templates", "__pycache__"}


class Report:
    def __init__(self) -> None:
        self.errors: list[tuple[str, str]] = []

    def error(self, where, message: str) -> None:
        self.errors.append((_display(where), message))


def _display(where) -> str:
    if isinstance(where, Path):
        try:
            return str(where.relative_to(ROOT))
        except ValueError:
            return str(where)
    return str(where)


def expected_stem(paper_id: str) -> str:
    return paper_id.replace("/", "_")


def load_yaml(path: Path, report: Report):
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        report.error(path, f"cannot read: {exc}")
        return None
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        report.error(path, f"invalid YAML: {exc}")
        return None
    if data is None:
        report.error(path, "file is empty")
        return None
    if not isinstance(data, dict):
        report.error(path, f"expected a mapping at the top level, got {type(data).__name__}")
        return None
    return data


def schema_validator(schema: dict, definition: str) -> Draft202012Validator:
    document = dict(schema)
    document["$ref"] = f"#/$defs/{definition}"
    return Draft202012Validator(document, format_checker=FormatChecker())


def schema_errors(data, schema: dict, definition: str) -> list[str]:
    validator = schema_validator(schema, definition)
    messages = []
    for err in sorted(validator.iter_errors(data), key=lambda e: list(e.absolute_path)):
        loc = "$" + "".join(
            f"[{p}]" if isinstance(p, int) else f".{p}" for p in err.absolute_path
        )
        messages.append(f"{loc}: {err.message}")
    return messages


def load_research_ids(papers_dir: Path, report: Report) -> dict[str, Path]:
    ids: dict[str, Path] = {}
    for path in sorted(papers_dir.glob("*.yaml")):
        data = load_yaml(path, report)
        if data is None:
            continue
        paper_id = data.get("id")
        if not isinstance(paper_id, str) or not paper_id:
            report.error(path, "missing string id")
            continue
        if paper_id in ids:
            report.error(path, f"duplicate research paper id {paper_id!r}")
            continue
        ids[paper_id] = path
    if not ids:
        report.error(papers_dir, "no research papers found")
    return ids


def check_relative_path(raw: str, stem: str, replication_dir: Path, where, report: Report, label: str) -> None:
    path = Path(raw)
    if path.is_absolute() or ".." in path.parts:
        report.error(where, f"{label} must be a relative path inside replication/")
        return
    if not path.parts or path.parts[0] != stem:
        report.error(where, f"{label} must start with {stem}/")
        return
    target = replication_dir / path
    if not target.exists():
        report.error(where, f"{label} does not exist: replication/{raw}")


def validate_protocol(
    data,
    schema: dict,
    where,
    report: Report,
    expected_paper_id: str | None = None,
    experiment_ids: set[str] | None = None,
    replication_dir: Path | None = None,
    stem: str | None = None,
) -> None:
    errors = schema_errors(data, schema, "protocol")
    if errors:
        for message in errors:
            report.error(where, message)
        return
    if expected_paper_id is not None and data["paper_id"] != expected_paper_id:
        report.error(where, f"protocol paper_id {data['paper_id']!r} does not match {expected_paper_id!r}")
    if experiment_ids is not None and data["experiment_id"] not in experiment_ids:
        report.error(where, f"protocol experiment_id {data['experiment_id']!r} is not in the catalog")
    if "results" in data and replication_dir is not None and stem is not None:
        check_relative_path(data["results"]["path"], stem, replication_dir, where, report, "protocol results.path")
        if data["status"] == "blocked" and data["results"]["outcome"] != "blocked":
            report.error(where, "blocked protocol must have results.outcome blocked")
        if data["status"] == "replicated" and data["results"]["outcome"] != "replicated":
            report.error(where, "replicated protocol must have results.outcome replicated")


def validate_catalog_data(catalog, schema: dict, research_ids: dict[str, Path], replication_dir: Path, report: Report) -> tuple[int, int]:
    errors = schema_errors(catalog, schema, "catalog")
    if errors:
        for message in errors:
            report.error("replication/catalog.yaml", message)
        return 0, 0

    papers = catalog["papers"]
    by_id: dict[str, dict] = {}
    seen_experiments: set[str] = set()
    experiment_count = 0

    for index, paper in enumerate(papers):
        paper_id = paper["paper_id"]
        where = f"replication/catalog.yaml:papers[{index}]"
        if paper_id in by_id:
            report.error(where, f"duplicate paper_id {paper_id!r}")
            continue
        by_id[paper_id] = paper
        if paper_id not in research_ids:
            report.error(where, f"paper_id {paper_id!r} has no matching research/papers entry")
        feasibility = paper["feasibility"]
        status = paper["status"]
        if feasibility == "not-replicable" and status != "not-replicable":
            report.error(where, "not-replicable paper must have status not-replicable")
        if status == "not-replicable" and feasibility != "not-replicable":
            report.error(where, "paper with status not-replicable must have feasibility not-replicable")
        if feasibility != "not-replicable" and not paper["experiments"]:
            report.error(where, "replicable/protocol-only paper must list at least one experiment")

        stem = expected_stem(paper_id)
        paper_folder = replication_dir / stem
        if paper_folder.exists() and not paper_folder.is_dir():
            report.error(where, f"expected paper path {stem}/ to be a directory")
        for exp_index, exp in enumerate(paper["experiments"]):
            exp_where = f"{where}.experiments[{exp_index}]"
            experiment_count += 1
            exp_id = exp["id"]
            if exp_id in seen_experiments:
                report.error(exp_where, f"duplicate experiment id {exp_id!r}")
            seen_experiments.add(exp_id)
            if exp["feasibility"] == "not-replicable" and exp["status"] != "not-replicable":
                report.error(exp_where, "not-replicable experiment must have status not-replicable")
            if exp["status"] == "not-replicable" and exp["feasibility"] != "not-replicable":
                report.error(exp_where, "experiment with status not-replicable must have feasibility not-replicable")
            for label in ("protocol", "results"):
                if label in exp:
                    check_relative_path(exp[label], stem, replication_dir, exp_where, report, label)

    for paper_id in sorted(set(research_ids) - set(by_id)):
        report.error("replication/catalog.yaml", f"missing catalog entry for research paper {paper_id!r}")

    expected_stems = {expected_stem(paper_id): paper_id for paper_id in by_id}
    if replication_dir.is_dir():
        for child in sorted(replication_dir.iterdir()):
            if not child.is_dir() or child.name in RESERVED_DIRS or child.name.startswith("."):
                continue
            if child.name not in expected_stems:
                report.error(child, "paper folder has no matching catalog stem")
    return len(by_id), experiment_count


def validate_protocol_files(schema: dict, catalog_by_id: dict[str, dict], replication_dir: Path, report: Report) -> int:
    count = 0
    for path in sorted(replication_dir.glob("*/experiments/*/protocol.yaml")):
        count += 1
        relative = path.relative_to(replication_dir)
        stem = relative.parts[0]
        paper_id = next((pid for pid in catalog_by_id if expected_stem(pid) == stem), None)
        data = load_yaml(path, report)
        if data is None:
            continue
        experiment_ids = {
            exp["id"]
            for paper in catalog_by_id.values()
            if expected_stem(paper["paper_id"]) == stem
            for exp in paper["experiments"]
        }
        validate_protocol(
            data,
            schema,
            path,
            report,
            expected_paper_id=paper_id,
            experiment_ids=experiment_ids,
            replication_dir=replication_dir,
            stem=stem,
        )
    return count


def check(root: Path = ROOT) -> int:
    replication_dir = root / "replication"
    schema_path = replication_dir / "schema.json"
    catalog_path = replication_dir / "catalog.yaml"
    papers_dir = root / "research" / "papers"
    report = Report()

    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        report.error(schema_path, f"cannot load schema: {exc}")
        schema = None

    research_ids = load_research_ids(papers_dir, report)
    catalog = load_yaml(catalog_path, report)
    paper_count = 0
    experiment_count = 0
    catalog_by_id: dict[str, dict] = {}
    if schema is not None and catalog is not None:
        paper_count, experiment_count = validate_catalog_data(catalog, schema, research_ids, replication_dir, report)
        if isinstance(catalog.get("papers"), list):
            catalog_by_id = {
                paper["paper_id"]: paper
                for paper in catalog["papers"]
                if isinstance(paper, dict) and isinstance(paper.get("paper_id"), str)
            }
        template_path = replication_dir / "templates" / "protocol.yaml"
        template = load_yaml(template_path, report)
        if template is not None:
            validate_protocol(template, schema, template_path, report)
        protocol_count = validate_protocol_files(schema, catalog_by_id, replication_dir, report)
    else:
        protocol_count = 0

    if report.errors:
        print("Replication validation failed:", file=sys.stderr)
        for where, message in report.errors:
            print(f"  {where}: {message}", file=sys.stderr)
        return 1

    print(f"ok: {paper_count} papers, {experiment_count} experiments, {protocol_count} protocol files")
    return 0


if __name__ == "__main__":
    sys.exit(check())
