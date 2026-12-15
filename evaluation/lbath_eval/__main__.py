#!/usr/bin/env python3
"""Evaluate one LBATH run bundle into a SCORECARD-v1 scorecard."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .bundle import BundleError, load_bundle, load_ground_truth
from .scorecard import ScorecardError, build_scorecard, write_scorecard


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m lbath_eval",
        description=(
            "Score a frozen run bundle against hidden ground truth and write a "
            "SCORECARD-v1 scorecard."
        ),
    )
    parser.add_argument("bundle", type=Path, help="run bundle JSON")
    parser.add_argument(
        "--ground-truth",
        type=Path,
        required=True,
        help="directory of hidden ground truth, one <episode-id>.json per episode",
    )
    parser.add_argument("--out", type=Path, help="scorecard path (default: stdout)")
    args = parser.parse_args(argv)

    try:
        bundle = load_bundle(args.bundle)
        ground_truth = load_ground_truth(args.ground_truth, bundle)
        scorecard = build_scorecard(bundle, ground_truth)
    except (BundleError, ScorecardError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.out:
        write_scorecard(args.out, scorecard)
        print(f"wrote {args.out}")
    else:
        import json

        print(json.dumps(scorecard, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
