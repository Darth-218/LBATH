#!/usr/bin/env python3
"""Reproduce a published scorecard and prove it is identical.

A run is only evidence if someone else can score it again and get the same
numbers. This script does that for one published run, using only committed
inputs and the hidden ground truth a reviewer supplies:

    python reproduce/verify.py reproduce/manifests/evaluator-fixture.yaml

It checks, in order:

1. the manifest matches `reproduce/manifest.schema.json`;
2. the run bundle still hashes to the recorded value;
3. the ground-truth directory still hashes to the recorded digest;
4. the bundle's experiment id equals the manifest's;
5. the evaluator version matches -- a different version may score differently,
   so this is fatal rather than a warning;
6. re-scoring the bundle produces a scorecard whose canonical hash matches the
   recorded one.

The canonical scorecard is the scorecard with `audit.generated_at` removed:
that field is the only thing a rerun is allowed to change.

`--record` (re)writes the hashes for a manifest you have just filled in.
It refuses to overwrite an existing manifest without `--force`, because an
accepted artifact bundle is immutable -- rerun into a new manifest instead.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from importlib import metadata
from pathlib import Path

import jsonschema
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
EVALUATION_DIR = REPO_ROOT / "evaluation"
MANIFEST_SCHEMA_PATH = Path(__file__).resolve().parent / "manifest.schema.json"

if str(EVALUATION_DIR) not in sys.path:
    sys.path.insert(0, str(EVALUATION_DIR))

from lbath_eval import (  # noqa: E402  (path bootstrap must run first)
    EVALUATOR_VERSION,
    BundleError,
    build_scorecard,
    load_bundle,
    load_ground_truth,
)

DEPENDENCIES = ("jsonschema", "PyYAML")
SKIP_DIR_NAMES = {"__pycache__"}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def directory_digest(path: Path) -> str:
    """One hash for a tree: sorted (relative path, file hash) pairs.

    Sorting makes the digest independent of filesystem order, and hashing the
    JSON rather than concatenating raw bytes keeps the file boundary explicit.
    `__pycache__` is skipped so importing the evaluator cannot change the digest.
    """
    root = Path(path)
    entries: list[dict[str, str]] = []
    for file_path in sorted(root.rglob("*")):
        if not file_path.is_file():
            continue
        parts = file_path.relative_to(root).parts
        if any(part in SKIP_DIR_NAMES for part in parts):
            continue
        entries.append(
            {
                "path": "/".join(parts),
                "sha256": sha256_file(file_path),
            }
        )
    payload = json.dumps(entries, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def canonical_scorecard(scorecard: dict[str, object]) -> bytes:
    stripped = copy.deepcopy(scorecard)
    audit = stripped.get("audit")
    if isinstance(audit, dict):
        audit.pop("generated_at", None)
    return json.dumps(
        stripped, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def scorecard_sha256(scorecard: dict[str, object]) -> str:
    return hashlib.sha256(canonical_scorecard(scorecard)).hexdigest()


def load_manifest(path: Path) -> dict[str, object]:
    manifest = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    schema = json.loads(MANIFEST_SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(manifest), key=lambda e: list(e.absolute_path))
    if errors:
        details = "; ".join(
            f"${'' if not e.absolute_path else '.' + '.'.join(str(p) for p in e.absolute_path)}: {e.message}"
            for e in errors
        )
        raise ValueError(f"manifest does not match manifest.schema.json: {details}")
    return manifest


def _repo_path(relative: str) -> Path:
    return REPO_ROOT / relative


def _installed_dependencies() -> list[dict[str, str]]:
    versions: list[dict[str, str]] = []
    for name in DEPENDENCIES:
        try:
            version = metadata.version(name)
        except metadata.PackageNotFoundError:
            version = "missing"
        versions.append({"name": name, "version": version})
    return versions


def _environment() -> dict[str, object]:
    return {
        "python": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "evaluator_version": EVALUATOR_VERSION,
        "dependencies": _installed_dependencies(),
    }


def _score(manifest: dict[str, object]) -> dict[str, object]:
    bundle_path = _repo_path(str(manifest["bundle"]["path"]))  # type: ignore[index]
    gt_path = _repo_path(str(manifest["ground_truth"]["path"]))  # type: ignore[index]
    bundle = load_bundle(bundle_path)
    ground_truth = load_ground_truth(gt_path, bundle)
    return build_scorecard(bundle, ground_truth)


def record(path: Path, force: bool) -> int:
    """Write the current hashes into an existing manifest."""
    if Path(path).exists() and not force:
        print(
            f"error: {path} already exists. An accepted run is immutable; "
            "rerun into a new manifest or pass --force to regenerate this one.",
            file=sys.stderr,
        )
        return 1

    manifest = load_manifest(path)
    bundle_path = _repo_path(str(manifest["bundle"]["path"]))  # type: ignore[index]
    gt_path = _repo_path(str(manifest["ground_truth"]["path"]))  # type: ignore[index]
    if not bundle_path.is_file():
        print(f"error: bundle not found: {bundle_path}", file=sys.stderr)
        return 1
    if not gt_path.is_dir():
        print(f"error: ground-truth directory not found: {gt_path}", file=sys.stderr)
        return 1

    try:
        scorecard = _score(manifest)
    except BundleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    manifest["bundle"] = {
        "path": str(manifest["bundle"]["path"]),  # type: ignore[index]
        "sha256": sha256_file(bundle_path),
    }
    manifest["ground_truth"] = {
        "path": str(manifest["ground_truth"]["path"]),  # type: ignore[index]
        "digest": directory_digest(gt_path),
    }
    manifest["scorecard"] = {"sha256": scorecard_sha256(scorecard)}
    manifest["environment"] = _environment()
    manifest["experiment_id"] = scorecard["experiment_id"]

    Path(path).write_text(
        yaml.safe_dump(manifest, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    print(f"recorded {path}")
    print(f"  scorecard sha256 {manifest['scorecard']['sha256']}")
    return 0


def verify(path: Path, out: Path | None) -> int:
    try:
        manifest = load_manifest(path)
    except (ValueError, yaml.YAMLError) as exc:
        print(f"FAIL  manifest: {exc}", file=sys.stderr)
        return 1

    failures: list[str] = []
    warnings: list[str] = []

    def check(condition: bool, label: str, detail: str) -> None:
        print(f"{'ok  ' if condition else 'FAIL'}  {label}: {detail}")
        if not condition:
            failures.append(label)

    bundle_path = _repo_path(str(manifest["bundle"]["path"]))  # type: ignore[index]
    gt_path = _repo_path(str(manifest["ground_truth"]["path"]))  # type: ignore[index]

    check(bundle_path.is_file(), "bundle", f"present at {manifest['bundle']['path']}")  # type: ignore[index]
    if not bundle_path.is_file():
        return 1
    check(
        sha256_file(bundle_path) == manifest["bundle"]["sha256"],  # type: ignore[index]
        "bundle hash",
        "matches manifest" if sha256_file(bundle_path) == manifest["bundle"]["sha256"] else "differs from manifest",  # type: ignore[index]
    )

    check(gt_path.is_dir(), "ground truth", f"present at {manifest['ground_truth']['path']}")  # type: ignore[index]
    if not gt_path.is_dir():
        print(
            "      (hidden ground truth is not committed; supply the directory the "
            "manifest names)",
            file=sys.stderr,
        )
        return 1
    gt_digest = directory_digest(gt_path)
    check(
        gt_digest == manifest["ground_truth"]["digest"],  # type: ignore[index]
        "ground-truth digest",
        "matches manifest" if gt_digest == manifest["ground_truth"]["digest"] else f"{gt_digest} != recorded",  # type: ignore[index]
    )

    try:
        bundle = load_bundle(bundle_path)
        scorecard = _score(manifest)
    except BundleError as exc:
        print(f"FAIL  scoring: {exc}", file=sys.stderr)
        return 1

    check(
        str(bundle.experiment_id) == str(manifest["experiment_id"]),
        "experiment id",
        f"bundle says {bundle.experiment_id}",
    )
    recorded_evaluator = str(manifest["environment"]["evaluator_version"])  # type: ignore[index]
    check(
        recorded_evaluator == EVALUATOR_VERSION,
        "evaluator version",
        f"{EVALUATOR_VERSION} (recorded {recorded_evaluator})",
    )

    produced = scorecard_sha256(scorecard)
    expected = str(manifest["scorecard"]["sha256"])  # type: ignore[index]
    check(produced == expected, "scorecard hash", expected if produced == expected else f"{produced} != {expected}")

    recorded_deps = {str(d["name"]): str(d["version"]) for d in manifest["environment"]["dependencies"]}  # type: ignore[index]
    for dependency in _installed_dependencies():
        recorded = recorded_deps.get(dependency["name"])
        if recorded is not None and recorded != dependency["version"]:
            warnings.append(
                f"{dependency['name']} {dependency['version']} installed, "
                f"{recorded} recorded (not fatal)"
            )

    for warning in warnings:
        print(f"warn  {warning}")

    if out is not None:
        Path(out).write_text(json.dumps(scorecard, indent=2) + "\n", encoding="utf-8")
        print(f"      wrote {out}")

    if failures:
        print(f"FAIL  {len(failures)} check(s) failed: {', '.join(failures)}")
        return 1
    print(f"PASS  reproduced {expected}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python reproduce/verify.py",
        description="Reproduce a published scorecard from its manifest.",
    )
    parser.add_argument("manifest", type=Path, help="reproduction manifest (YAML)")
    parser.add_argument(
        "--record",
        action="store_true",
        help="write current hashes into the manifest instead of verifying",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="allow --record to overwrite an existing manifest",
    )
    parser.add_argument("--out", type=Path, help="write the reproduced scorecard here")
    args = parser.parse_args(argv)

    if not args.manifest.is_file():
        print(f"error: no manifest at {args.manifest}", file=sys.stderr)
        return 1
    if args.record:
        return record(args.manifest, args.force)
    return verify(args.manifest, args.out)


if __name__ == "__main__":
    sys.exit(main())
