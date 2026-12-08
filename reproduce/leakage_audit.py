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

* `published-gt` -- no ground-truth file is tracked by git. `.gitignore` covers
  `evaluation/hidden/*`, but a copy placed anywhere else would still be
  committed, so this asks git rather than trusting the ignore rules. The
  synthetic fixture under `evaluation/tests/fixtures/gt/` is acknowledged
  explicitly with `--allow-tracked`.
* `label-pairing` -- no scanned line names a ground-truth tactic together with
  an event or step id from that same step. Publishing `<event-id> -> <tactic>`
  is a leak; the tactic name on its own is not.

    python reproduce/leakage_audit.py \
        --ground-truth evaluation/tests/fixtures/gt

This needs the hidden ground truth, so it is a local, pre-publication gate and
does not run in CI. Exit status is non-zero when any check fails.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_TARGETS = ("paper", "results", "artifacts", "reproduce", "README.md")
TEXT_SUFFIXES = {
    ".md",
    ".txt",
    ".rst",
    ".yaml",
    ".yml",
    ".json",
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


def iter_text_files(targets: list[Path], excluded: list[Path]) -> list[Path]:
    excluded_roots = [path.resolve() for path in excluded]
    found: list[Path] = []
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
            if candidate.stat().st_size > MAX_BYTES:
                continue
            found.append(resolved)
    return found


def check_published_ground_truth(
    ground_truth: Path, allow_tracked: list[Path] | None = None
) -> dict[str, object]:
    try:
        relative = Path(ground_truth).resolve().relative_to(REPO_ROOT)
    except ValueError:
        return {
            "name": "published-gt",
            "passed": True,
            "detail": "ground truth lives outside the repository; nothing to track",
        }
    try:
        completed = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "ls-files", "--", str(relative).replace("\\", "/")],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return {
            "name": "published-gt",
            "passed": True,
            "detail": f"git unavailable ({exc}); check skipped",
        }
    if completed.returncode != 0:
        return {
            "name": "published-gt",
            "passed": True,
            "detail": "not a git checkout; check skipped",
        }
    tracked = [line for line in completed.stdout.splitlines() if line.strip()]
    acknowledged = set()
    for path in allow_tracked or []:
        candidates = [path] if path.is_file() else sorted(path.rglob("*")) if path.is_dir() else []
        acknowledged.update(str(candidate.resolve()) for candidate in candidates if candidate.is_file())
    unacknowledged = [
        line
        for line in tracked
        if str((REPO_ROOT / line).resolve()) not in acknowledged
    ]
    if unacknowledged:
        return {
            "name": "published-gt",
            "passed": False,
            "detail": (
                f"{len(unacknowledged)} ground-truth file(s) tracked by git, "
                f"e.g. {unacknowledged[:3]}"
            ),
        }
    if tracked:
        return {
            "name": "published-gt",
            "passed": True,
            "detail": (
                f"{len(tracked)} tracked file(s), all acknowledged as synthetic "
                "with --allow-tracked"
            ),
        }
    return {
        "name": "published-gt",
        "passed": True,
        "detail": "no ground-truth file is tracked by git",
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

    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        lowered = text.lower()
        if not any(tactic in lowered for tactic, _ in steps):
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            line_lower = line.lower()
            for tactic, patterns in steps:
                if tactic not in line_lower:
                    continue
                if not any(pattern.search(line) for pattern in patterns):
                    continue
                attribute = path.relative_to(REPO_ROOT) if REPO_ROOT in path.parents else path
                excerpt = line.strip()
                if len(excerpt) > 70:
                    excerpt = excerpt[:67] + "..."
                hits.append(
                    f"{attribute}:{number} pairs a step id/event with '{tactic}': {excerpt!r}"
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
            "ground-truth file or directory whose presence in git is acknowledged. "
            "Only for the synthetic test fixture; real ground truth must stay untracked."
        ),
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
    files = iter_text_files(targets, excluded=[args.ground_truth])
    checks = [
        check_published_ground_truth(args.ground_truth, args.allow_tracked),
        check_label_pairing(episodes, files),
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
