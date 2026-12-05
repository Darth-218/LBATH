#!/usr/bin/env python3
"""Write or check `corpus/manifest.json` and `corpus/reports/coverage.md`.

    python corpus/build.py          # write both generated files
    python corpus/build.py --check  # verify they are current, exit 1 if not
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from corpus import model


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify the generated files are up to date instead of writing them",
    )
    args = parser.parse_args(argv)

    if args.check:
        problems = model.check()
        for problem in problems:
            print(f"corpus: {problem}", file=sys.stderr)
        if problems:
            return 1
        manifest = model.build_manifest()
        print(
            f"corpus: clean — {len(manifest['scenarios'])} scenarios, "
            f"digest {manifest['manifest_sha256']}"
        )
        return 0

    manifest = model.build_manifest()
    model.MANIFEST_PATH.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    model.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    (model.REPORTS_DIR / "coverage.md").write_text(
        model.render_coverage(manifest), encoding="utf-8"
    )
    print(
        f"corpus: wrote manifest with {len(manifest['scenarios'])} scenarios "
        f"({sum(1 for s in manifest['scenarios'] if s['split'] == 'dev')} dev, "
        f"{sum(1 for s in manifest['scenarios'] if s['split'] == 'holdout')} holdout), "
        f"digest {manifest['manifest_sha256']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
