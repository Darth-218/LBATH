#!/usr/bin/env python3
"""Audit published artifacts for ground-truth labels before release.

The scorecard's own leakage checks run inside the evaluator, on the run bundle:
`mount`, `tool-schema`, `split-isolation` are attested by the harness and
`trace-grep` scans the retrieval queries the hunter sent. None of them look at
the repository a reviewer actually reads, so a leak can survive them.

This script covers that gap. It looks for **labels**, not identifiers, because
the identifiers are not the secret: the hunter legitimately sees event ids in
the telemetry. What must never be published is the *pairing* of an event with
the step or tactic it belongs to, or the ground truth itself.

Checks:

* `published-gt` -- no ground-truth file is tracked by git, *anywhere*. `.gitignore`
  covers `evaluation/hidden/*`, but a copy placed anywhere else would still be
  committed, so this asks git for every tracked file and reports one that sits
  under the ground-truth directory, is byte-identical to a ground-truth file, or
  parses as the same episode with the same `episode_id`. If git cannot answer,
  the check fails closed: "cannot tell" is not "safe". The synthetic fixture under
  `evaluation/tests/fixtures/` is the only path `--allow-tracked` accepts.
 * `label-pairing` -- no ground-truth tactic appears within
  `PAIRING_WINDOW_LINES` of an event or step id from that same step. Publishing
  `<event-id> -> <tactic>` is a leak, including a pretty-printed JSON object that
  keeps `tactic` and `event_ids` on separate lines; the tactic name on its own,
  or far from any of its ids, is not.
* `scan-coverage` -- every candidate publication file was actually read. A file
  over `--max-bytes` is reported and fails the gate rather than being skipped,
  because a silently skipped CSV is exactly where a leak survives.

    python reproduce/leakage_audit.py \\
        --ground-truth evaluation/tests/fixtures/gt \\
        --allow-tracked evaluation/tests/fixtures/gt

This needs the hidden ground truth, so it is a local, pre-publication gate and
does not run in CI. Exit status is non-zero when any check fails.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_TARGETS = ("paper", "results", "experiments", "artifacts", "reproduce", "README.md")
# A pairing is a tactic and an id from that same step close enough to be read as
# a label, not just on the same line: a re-serialized JSON object puts `tactic`
# and `event_ids` up to a couple of lines apart.
PAIRING_WINDOW_LINES = 3
# Every surface a result is published on, not just Markdown: #12 asks for CSV
# results and the paper is typeset from LaTeX.
TEXT_SUFFIXES = {
    ".md",
    ".txt",
    ".rst",
    ".yaml",
    ".yml",
    ".json",
    ".jsonl",
    ".csv",
    ".tsv",
    ".tex",
    ".html",
    ".htm",
    ".py",
    ".toml",
    ".cfg",
    ".j2",
    ".jinja",
    ".prompt",
}
SKIP_DIR_NAMES = {"__pycache__", ".git", "node_modules"}
# Tests hold synthetic leak samples on purpose; they are not publication
# surfaces. A file passed explicitly is always scanned.
WALK_SKIP_DIR_NAMES = SKIP_DIR_NAMES | {"tests"}
MAX_BYTES = 2_000_000
# The only ground truth that may be tracked, and the only paths
# `--allow-tracked` accepts: the synthetic fixture, never real ground truth.
SYNTHETIC_FIXTURES_ROOT = REPO_ROOT / "evaluation" / "tests" / "fixtures"
STRUCTURED_SUFFIXES = {".json", ".yaml", ".yml"}


def _identifier_pattern(identifier: str) -> re.Pattern[str]:
    """Boundary match, so `m1` does not fire inside `m10` or inside a word."""
    return re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(identifier)}(?![A-Za-z0-9_-])")


def load_ground_truth(directory: Path) -> list[dict[str, object]]:
    episodes: list[dict[str, object]] = []
    for path in sorted(Path(directory).glob("*.json")):
        document = json.loads(path.read_text(encoding="utf-8"))
        if "steps" in document:
            episodes.append(document)
    return episodes


def iter_text_files(
    targets: list[Path], excluded: list[Path], max_bytes: int = MAX_BYTES
) -> tuple[list[Path], list[Path]]:
    """Publication files worth scanning, and the ones too large to scan.

    The second list is returned rather than dropped: a gate that silently skips
    a 3 MB CSV cannot claim to have audited the publication.
    """
    excluded_roots = [path.resolve() for path in excluded]
    found: list[Path] = []
    oversized: list[Path] = []
    for target in targets:
        path = target if target.is_absolute() else REPO_ROOT / target
        if path.is_file():
            candidates = [path]
            skip_names: set[str] = SKIP_DIR_NAMES
        elif path.is_dir():
            candidates = sorted(path.rglob("*"))
            skip_names = WALK_SKIP_DIR_NAMES
        else:
            print(f"warn  scan target does not exist: {path}", file=sys.stderr)
            continue
        for candidate in candidates:
            if not candidate.is_file():
                continue
            resolved = candidate.resolve()
            if any(root == resolved or root in resolved.parents for root in excluded_roots):
                continue
            if any(part in skip_names for part in resolved.parts):
                continue
            if candidate.suffix.lower() not in TEXT_SUFFIXES:
                continue
            if candidate.stat().st_size > max_bytes:
                oversized.append(resolved)
                continue
            found.append(resolved)
    return found, oversized


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _ground_truth_files(ground_truth: Path) -> list[Path]:
    return sorted(path.resolve() for path in Path(ground_truth).rglob("*") if path.is_file())


def _parses_as_episode(path: Path, episode_ids: set[str]) -> bool:
    """Whether a tracked file is the ground truth with different formatting.

    Re-indenting a JSON answer key defeats any byte comparison, so structured
    files outside the directory are also parsed and matched on identity.
    """
    if path.suffix.lower() not in STRUCTURED_SUFFIXES:
        return False
    try:
        if path.stat().st_size > MAX_BYTES:
            return False
        text = path.read_text(encoding="utf-8")
        document = json.loads(text) if path.suffix.lower() == ".json" else yaml.safe_load(text)
    except (OSError, UnicodeDecodeError, ValueError):
        return False
    return (
        isinstance(document, dict)
        and "steps" in document
        and str(document.get("episode_id", "")) in episode_ids
    )


def find_ground_truth_copies(
    tracked: list[Path], ground_truth: Path, acknowledged: set[Path]
) -> list[str]:
    """Ground-truth files that git tracks, wherever they live.

    A copy is anything under the ground-truth directory, anything byte-identical
    to a ground-truth file, or anything that parses as one of its episodes.
    """
    ground_truth = Path(ground_truth).resolve()
    gt_files = _ground_truth_files(ground_truth)
    fingerprints = {_sha256_file(path): path.name for path in gt_files}
    episode_ids: set[str] = set()
    for path in gt_files:
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        if isinstance(document, dict) and "episode_id" in document:
            episode_ids.add(str(document["episode_id"]))

    offenders: list[str] = []
    for path in tracked:
        resolved = Path(path).resolve()
        if resolved in acknowledged or not resolved.is_file():
            continue
        try:
            relative = resolved.relative_to(REPO_ROOT.resolve()).as_posix()
        except ValueError:
            relative = str(resolved)
        if ground_truth in resolved.parents:
            offenders.append(f"{relative} is inside the ground-truth directory")
        elif (digest := _sha256_file(resolved)) in fingerprints:
            offenders.append(
                f"{relative} is a byte-identical copy of {fingerprints[digest]}"
            )
        elif _parses_as_episode(resolved, episode_ids):
            offenders.append(f"{relative} parses as a ground-truth episode")
    return offenders


def _acknowledged_files(allow_tracked: list[Path] | None) -> tuple[set[Path], list[str]]:
    """Resolve `--allow-tracked`, rejecting anything that is not the fixture."""
    acknowledged: set[Path] = set()
    rejected: list[str] = []
    synthetic_root = SYNTHETIC_FIXTURES_ROOT.resolve()
    for path in allow_tracked or []:
        root = Path(path).resolve()
        if root != synthetic_root and synthetic_root not in root.parents:
            rejected.append(str(path))
            continue
        candidates = [root] if root.is_file() else sorted(root.rglob("*"))
        acknowledged.update(candidate.resolve() for candidate in candidates if candidate.is_file())
    return acknowledged, rejected


def check_published_ground_truth(
    ground_truth: Path,
    allow_tracked: list[Path] | None = None,
    allow_unverified_git: bool = False,
) -> dict[str, object]:
    acknowledged, rejected = _acknowledged_files(allow_tracked)
    if rejected:
        return {
            "name": "published-gt",
            "passed": False,
            "detail": (
                f"--allow-tracked only accepts the synthetic fixture under "
                f"{SYNTHETIC_FIXTURES_ROOT.relative_to(REPO_ROOT).as_posix()}; "
                f"refused {rejected[:3]}"
            ),
        }

    ground_truth = Path(ground_truth).resolve()
    if ground_truth == REPO_ROOT.resolve() or REPO_ROOT.resolve() not in ground_truth.parents:
        return {
            "name": "published-gt",
            "passed": True,
            "detail": "ground truth lives outside the repository; nothing to track",
        }

    try:
        completed = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "ls-files"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        if allow_unverified_git:
            return {
                "name": "published-gt",
                "passed": True,
                "detail": (
                    f"git unavailable ({exc}); ground-truth tracking was not verified "
                    "(overridden by --allow-unverifiable-git)"
                ),
            }
        return {
            "name": "published-gt",
            "passed": False,
            "detail": (
                f"git unavailable ({exc}); cannot prove ground truth is untracked. "
                "Pass --allow-unverifiable-git to override this deliberately."
            ),
        }
    if completed.returncode != 0:
        if allow_unverified_git:
            return {
                "name": "published-gt",
                "passed": True,
                "detail": (
                    f"not a git checkout ({completed.stderr.strip() or 'git failed'}); "
                    "ground-truth tracking was not verified "
                    "(overridden by --allow-unverifiable-git)"
                ),
            }
        return {
            "name": "published-gt",
            "passed": False,
            "detail": (
                "not a git checkout; cannot prove ground truth is untracked. "
                "Pass --allow-unverifiable-git to override this deliberately."
            ),
        }

    tracked = [REPO_ROOT / line for line in completed.stdout.splitlines() if line.strip()]
    offenders = find_ground_truth_copies(tracked, ground_truth, acknowledged)
    if offenders:
        shown = "; ".join(offenders[:3])
        more = f" (+{len(offenders) - 3} more)" if len(offenders) > 3 else ""
        return {
            "name": "published-gt",
            "passed": False,
            "detail": f"{len(offenders)} ground-truth copy(ies) tracked by git: {shown}{more}",
        }
    if acknowledged:
        return {
            "name": "published-gt",
            "passed": True,
            "detail": (
                f"{len(tracked)} tracked file(s) inspected; ground truth appears only "
                f"under acknowledged synthetic paths ({len(acknowledged)} file(s))"
            ),
        }
    return {
        "name": "published-gt",
        "passed": True,
        "detail": f"{len(tracked)} tracked file(s) inspected; no ground truth is tracked",
    }


def check_label_pairing(
    episodes: list[dict[str, object]], files: list[Path]
) -> dict[str, object]:
    hits: list[str] = []

    # Pre-compile per step so the scan stays linear in file size.
    steps: list[tuple[str, list[re.Pattern[str]]]] = []
    for episode in episodes:
        for step in episode.get("steps", []):  # type: ignore[union-attr]
            step_id = str(step.get("step_id", ""))
            tactic = str(step.get("tactic", "")).strip().lower()
            if not tactic:
                continue
            identifiers = {step_id} if step_id else set()
            identifiers.update(str(value) for value in step.get("event_ids", []) or [])
            identifiers.update(str(value) for value in step.get("context_event_ids", []) or [])
            identifiers.discard("")
            steps.append((tactic, [_identifier_pattern(value) for value in sorted(identifiers)]))

    tactics = sorted({tactic for tactic, _ in steps})
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        lowered = text.lower()
        if not any(tactic in lowered for tactic in tactics):
            continue

        lines = text.splitlines()
        tactic_at: dict[str, list[int]] = {tactic: [] for tactic in tactics}
        id_at: dict[str, list[int]] = {tactic: [] for tactic in tactics}
        for number, line in enumerate(lines, start=1):
            line_lower = line.lower()
            for tactic, patterns in steps:
                if tactic in line_lower:
                    tactic_at[tactic].append(number)
                if any(pattern.search(line) for pattern in patterns):
                    id_at[tactic].append(number)

        reported: set[tuple[int, str]] = set()
        for tactic in tactics:
            for tactic_line in tactic_at[tactic]:
                near = [
                    number
                    for number in id_at[tactic]
                    if abs(number - tactic_line) <= PAIRING_WINDOW_LINES
                ]
                if not near or (min(near), tactic) in reported:
                    continue
                reported.add((min(near), tactic))
                attribute = path.relative_to(REPO_ROOT) if REPO_ROOT in path.parents else path
                excerpt = lines[min(near) - 1].strip()
                if len(excerpt) > 70:
                    excerpt = excerpt[:67] + "..."
                hits.append(
                    f"{attribute}:{min(near)} pairs a step id/event with '{tactic}': {excerpt!r}"
                )

    if hits:
        return {
            "name": "label-pairing",
            "passed": False,
            "detail": "; ".join(hits[:3]) + (f" (+{len(hits) - 3} more)" if len(hits) > 3 else ""),
        }
    return {
        "name": "label-pairing",
        "passed": True,
        "detail": f"no tactic is published next to a step or event id in {len(files)} file(s)",
    }


def check_scan_coverage(oversized: list[Path], max_bytes: int) -> dict[str, object]:
    if oversized:
        names = ", ".join(
            str(path.relative_to(REPO_ROOT)) if REPO_ROOT in path.parents else str(path)
            for path in oversized[:3]
        )
        more = f" (+{len(oversized) - 3} more)" if len(oversized) > 3 else ""
        return {
            "name": "scan-coverage",
            "passed": False,
            "detail": (
                f"{len(oversized)} publication file(s) exceed {max_bytes} bytes and were "
                f"not audited: {names}{more}. Raise --max-bytes or publish them differently."
            ),
        }
    return {
        "name": "scan-coverage",
        "passed": True,
        "detail": f"every candidate publication file is below {max_bytes} bytes",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python reproduce/leakage_audit.py",
        description="Check published artifacts for hidden-ground-truth labels.",
    )
    parser.add_argument(
        "--ground-truth",
        type=Path,
        required=True,
        help="directory of hidden ground truth, one <episode-id>.json per episode",
    )
    parser.add_argument(
        "--scan",
        type=Path,
        nargs="+",
        help=(
            "files or directories to audit "
            f"(default: {' '.join(DEFAULT_TARGETS)})"
        ),
    )
    parser.add_argument(
        "--allow-tracked",
        type=Path,
        nargs="+",
        metavar="PATH",
        help=(
            "synthetic fixture file or directory whose presence in git is acknowledged. "
            "Only paths under evaluation/tests/fixtures/ are accepted; real ground "
            "truth must stay untracked."
        ),
    )
    parser.add_argument(
        "--allow-unverifiable-git",
        action="store_true",
        help=(
            "pass `published-gt` when git cannot answer, instead of failing closed. "
            "Deliberate override for a source tarball without history."
        ),
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=MAX_BYTES,
        help=f"largest publication file to scan; larger ones fail the gate (default {MAX_BYTES})",
    )
    parser.add_argument("--json", action="store_true", help="emit a JSON report")
    args = parser.parse_args(argv)

    if not args.ground_truth.is_dir():
        print(f"error: no ground-truth directory at {args.ground_truth}", file=sys.stderr)
        return 1

    episodes = load_ground_truth(args.ground_truth)
    if not episodes:
        print(f"error: no episode files in {args.ground_truth}", file=sys.stderr)
        return 1

    targets = list(args.scan) if args.scan else [Path(name) for name in DEFAULT_TARGETS]
    files, oversized = iter_text_files(
        targets, excluded=[args.ground_truth], max_bytes=args.max_bytes
    )
    checks = [
        check_published_ground_truth(
            args.ground_truth, args.allow_tracked, allow_unverified_git=args.allow_unverifiable_git
        ),
        check_label_pairing(episodes, files),
        check_scan_coverage(oversized, max_bytes=args.max_bytes),
    ]
    passed = all(bool(check["passed"]) for check in checks)

    if args.json:
        print(json.dumps({"passed": passed, "checks": checks}, indent=2))
    else:
        for check in checks:
            status = "ok  " if check["passed"] else "FAIL"
            print(f"{status}  {check['name']}: {check['detail']}")
        print(f"{'PASS' if passed else 'FAIL'}  {len(files)} file(s) audited")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
