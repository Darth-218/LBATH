#!/usr/bin/env python3
"""Reproduce a published scorecard and prove it is identical.

A run is only evidence if someone else can score it again and get the same
numbers. This script does that for one published run, using only committed
inputs and the hidden ground truth a reviewer supplies:

    python reproduce/verify.py reproduce/manifests/evaluator-fixture.yaml

It checks, in order:

1. the manifest matches `reproduce/manifest.schema.json`, and every path in it
   stays inside the repository (absolute paths and `..` are rejected);
2. the recorded `command` is the one that reproduces this manifest;
3. the run bundle still hashes to the recorded value;
4. the ground-truth directory still hashes to the recorded digest;
5. the bundle's experiment id equals the manifest's;
6. the working tree is still at the recorded `code.commit` -- a scorecard from
   other code is not the same scorecard, so this is fatal;
7. the interpreter's major.minor and the evaluator version match -- both can
   change scoring, so both are fatal (a patch-level difference only warns);
8. re-scoring the bundle produces a scorecard whose canonical hash matches the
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
import shlex
import subprocess
import sys
from importlib import metadata
from pathlib import Path

import jsonschema
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
EVALUATION_DIR = REPO_ROOT / "evaluation"
MANIFEST_SCHEMA_PATH = Path(__file__).resolve().parent / "manifest.schema.json"
CANONICAL_COMMAND_PROGRAM = "reproduce/verify.py"

if str(EVALUATION_DIR) not in sys.path:
    sys.path.insert(0, str(EVALUATION_DIR))

from lbath_eval import (  # noqa: E402  (path bootstrap must run first)
    EVALUATOR_VERSION,
    BundleError,
    ScorecardError,
    build_scorecard,
    load_bundle,
    load_ground_truth,
)

# A CLI that gates a release must print FAIL for every bad input, never a
# traceback. BundleError and ScorecardError are the evaluator's own; the rest
# cover an unreadable or malformed ground-truth file, which load_ground_truth
# does not wrap on every path.
SCORING_ERRORS = (BundleError, ScorecardError, OSError, ValueError, KeyError)

DEPENDENCIES = ("jsonschema", "PyYAML")
SKIP_DIR_NAMES = {"__pycache__"}


def sha256_file(path: Path) -> str:
    """Hash a file with CRLF normalized to LF.

    A Windows checkout has CRLF line endings while CI checks out LF. Normalizing
    keeps both on the hash recorded in the manifest.
    """
    digest = hashlib.sha256()
    carry = b""
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            chunk = carry + chunk
            if chunk.endswith(b"\r"):
                carry = b"\r"
                chunk = chunk[:-1]
            else:
                carry = b""
            digest.update(chunk.replace(b"\r\n", b"\n"))
    if carry:
        digest.update(carry)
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


def _validate_manifest(manifest: object) -> None:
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


def load_manifest(path: Path) -> dict[str, object]:
    manifest = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    _validate_manifest(manifest)
    return manifest


def _repo_path(relative: str, label: str = "path") -> Path:
    """Resolve a manifest path, refusing anything that leaves the repository.

    The schema already rejects absolute paths and `..` segments; this repeats the
    rule on the resolved path so a symlink or an unusual spelling cannot escape
    either. It is the loader, not the schema, that decides what gets opened.
    """
    candidate = Path(relative)
    if candidate.is_absolute() or candidate.drive:
        raise ValueError(f"{label} must be relative to the repository root: {relative!r}")
    root = REPO_ROOT.resolve()
    resolved = (root / candidate).resolve()
    if resolved != root and root not in resolved.parents:
        raise ValueError(f"{label} escapes the repository: {relative!r}")
    return resolved


def git_commit(repo_root: Path = REPO_ROOT) -> str | None:
    """The commit currently checked out, or None when git cannot answer."""
    try:
        completed = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if completed.returncode != 0:
        return None
    commit = completed.stdout.strip()
    return commit or None


def git_succeeds(args: list[str], repo_root: Path = REPO_ROOT) -> bool:
    try:
        completed = subprocess.run(
            ["git", "-C", str(repo_root), *args],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return False
    return completed.returncode == 0


def git_dirty(repo_root: Path = REPO_ROOT) -> bool | None:
    """Whether tracked files have uncommitted changes, or None without git."""
    try:
        completed = subprocess.run(
            ["git", "-C", str(repo_root), "status", "--porcelain", "--untracked-files=no"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if completed.returncode != 0:
        return None
    return bool(completed.stdout.strip())


def _installed_dependencies() -> list[dict[str, str]]:
    versions: list[dict[str, str]] = []
    for name in DEPENDENCIES:
        try:
            version = metadata.version(name)
        except metadata.PackageNotFoundError:
            version = "missing"
        versions.append({"name": name, "version": version})
    return versions


def current_python() -> str:
    return f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"


def python_series(version: str) -> str:
    """"3.12.10" -> "3.12"; an unparsable version stays distinct from any real one."""
    parts = version.split(".")
    return ".".join(parts[:2]) if len(parts) >= 2 else version


def _environment() -> dict[str, object]:
    return {
        "python": current_python(),
        "evaluator_version": EVALUATOR_VERSION,
        "dependencies": _installed_dependencies(),
    }


def canonical_command(manifest_path: Path) -> str:
    """The command that reproduces `manifest_path`, relative to the repo root."""
    resolved = Path(manifest_path).resolve()
    relative = resolved.relative_to(REPO_ROOT.resolve())
    return f"python reproduce/verify.py {relative.as_posix()}"


def check_command(command: str, manifest_path: Path) -> tuple[bool, str]:
    """The recorded command must actually name this manifest.

    Recording a command and never reading it would make the field decoration.
    This accepts only `python[3] reproduce/verify.py <manifest>`, with the path
    resolving to the manifest being verified.
    """
    try:
        parts = shlex.split(command)
    except ValueError as exc:
        return False, f"cannot parse command ({exc})"
    if len(parts) != 3 or parts[0] not in {"python", "python3"} or parts[1] != CANONICAL_COMMAND_PROGRAM:
        return False, (
            "expected `python reproduce/verify.py <manifest>`, "
            f"recorded {command!r}"
        )
    named = Path(parts[2])
    if not named.is_absolute():
        named = REPO_ROOT / named
    if named.resolve() != Path(manifest_path).resolve():
        return False, f"names {parts[2]}, not this manifest"
    return True, command


def _score(manifest: dict[str, object]) -> dict[str, object]:
    bundle_path = _repo_path(str(manifest["bundle"]["path"]), "bundle.path")  # type: ignore[index]
    gt_path = _repo_path(str(manifest["ground_truth"]["path"]), "ground_truth.path")  # type: ignore[index]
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

    try:
        manifest = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        print(f"error: cannot read {path}: {exc}", file=sys.stderr)
        return 1
    if not isinstance(manifest, dict):
        print(f"error: {path} is not a manifest object", file=sys.stderr)
        return 1

    try:
        bundle_path = _repo_path(str(manifest["bundle"]["path"]), "bundle.path")
        gt_path = _repo_path(str(manifest["ground_truth"]["path"]), "ground_truth.path")
        command = canonical_command(path)
    except (KeyError, TypeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if not bundle_path.is_file():
        print(f"error: bundle not found: {bundle_path}", file=sys.stderr)
        return 1
    if not gt_path.is_dir():
        print(f"error: ground-truth directory not found: {gt_path}", file=sys.stderr)
        return 1
    commit = git_commit()
    if commit is None:
        print(
            "error: cannot record code.commit: git did not report a HEAD commit. "
            "A published run must pin the code that scored it.",
            file=sys.stderr,
        )
        return 1

    try:
        scorecard = _score(manifest)
    except SCORING_ERRORS as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    manifest["bundle"] = {
        "path": str(manifest["bundle"]["path"]),
        "sha256": sha256_file(bundle_path),
    }
    manifest["ground_truth"] = {
        "path": str(manifest["ground_truth"]["path"]),
        "digest": directory_digest(gt_path),
    }
    manifest["scorecard"] = {"sha256": scorecard_sha256(scorecard)}
    manifest["environment"] = _environment()
    manifest["code"] = {"commit": commit, "dirty": bool(git_dirty())}
    manifest["experiment_id"] = scorecard["experiment_id"]
    manifest["command"] = command

    # Validate the result, not the input: a manifest gaining a required field
    # must still be recordable once, and a bad edit must never be written.
    try:
        _validate_manifest(manifest)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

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

    try:
        bundle_path = _repo_path(str(manifest["bundle"]["path"]), "bundle.path")  # type: ignore[index]
        gt_path = _repo_path(str(manifest["ground_truth"]["path"]), "ground_truth.path")  # type: ignore[index]
    except ValueError as exc:
        print(f"FAIL  paths: {exc}", file=sys.stderr)
        return 1

    command_ok, command_detail = check_command(str(manifest["command"]), path)
    check(command_ok, "command", command_detail)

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
    except SCORING_ERRORS as exc:
        print(f"FAIL  scoring: {exc}", file=sys.stderr)
        return 1

    check(
        str(bundle.experiment_id) == str(manifest["experiment_id"]),
        "experiment id",
        f"bundle says {bundle.experiment_id}",
    )

    recorded_commit = str(manifest["code"]["commit"])  # type: ignore[index]
    current_commit = git_commit()
    if current_commit is None:
        check(False, "code commit", "git did not report HEAD; the recorded commit cannot be verified")
    elif current_commit == recorded_commit:
        check(True, "code commit", f"HEAD {current_commit}")
    else:
        # A later commit is fine only when it did not touch the evaluator, which
        # is what scoring depends on. Otherwise the recorded code is not this code.
        unchanged = git_succeeds(
            ["diff", "--quiet", recorded_commit, current_commit, "--", "evaluation"]
        )
        check(
            unchanged,
            "code commit",
            (
                f"HEAD {current_commit} is ahead of recorded {recorded_commit}, "
                "and evaluation/ is unchanged since then"
                if unchanged
                else f"HEAD {current_commit} != recorded {recorded_commit}, and evaluation/ changed since"
            ),
        )
    if manifest["code"]["dirty"]:  # type: ignore[index]
        warnings.append(
            "manifest was recorded from a dirty working tree; the commit alone "
            "does not reproduce it"
        )

    recorded_evaluator = str(manifest["environment"]["evaluator_version"])  # type: ignore[index]
    check(
        recorded_evaluator == EVALUATOR_VERSION,
        "evaluator version",
        f"{EVALUATOR_VERSION} (recorded {recorded_evaluator})",
    )

    recorded_python = str(manifest["environment"]["python"])  # type: ignore[index]
    check(
        python_series(recorded_python) == python_series(current_python()),
        "python version",
        f"{current_python()} (recorded {recorded_python})",
    )
    if recorded_python != current_python():
        warnings.append(
            f"python {current_python()} installed, {recorded_python} recorded "
            "(same major.minor, not fatal)"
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
