#!/usr/bin/env bash
set -euo pipefail

usage() {
  printf 'usage: %s [docs|research|scorecard|corpus|replication|experiments|all]\n' "${0##*/}" >&2
}

if (( $# > 1 )); then
  usage
  exit 2
fi

mode="${1:-all}"
root="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$root"

run_docs() {
  python3 scripts/check_links.py
  python3 artifacts/authority-policy-v1/validate.py
}

run_scorecard() {
  python3 -B -m unittest discover -s artifacts/scorecard-v1 -t artifacts/scorecard-v1
}

run_experiments() {
  if ! python3 -c "import jsonschema, yaml" >/dev/null 2>&1; then
    printf 'Missing experiment dependencies. Run: pip install jsonschema PyYAML\n' >&2
    exit 1
  fi

  python3 experiments/validate_registry.py
  python3 evaluation/suite_fixture.py --check
  python3 -B -m unittest discover -s experiments/tests -t experiments
}

run_research() {
  if command -v nix-shell >/dev/null 2>&1; then
    nix-shell --run "python research/scripts/test_validate.py && python research/scripts/validate.py && python research/scripts/render.py && python research/scripts/render.py --check"
    return
  fi

  if ! python3 -c "import jsonschema, yaml" >/dev/null 2>&1; then
    printf 'Missing research dependencies. Run: pip install -r research/requirements.txt\n' >&2
    exit 1
  fi

  python3 research/scripts/test_validate.py
  python3 research/scripts/validate.py
  python3 research/scripts/render.py
  python3 research/scripts/render.py --check
}

run_corpus() {
  if ! python3 -c "import jsonschema" >/dev/null 2>&1; then
    printf 'Missing corpus dependencies. Run: pip install jsonschema\n' >&2
    exit 1
  fi

  python3 corpus/build.py --check
  python3 -m unittest discover -s corpus/tests -t corpus
}

run_replication() {
  if command -v nix-shell >/dev/null 2>&1; then
    nix-shell --run "python replication/scripts/test_validate.py && python replication/scripts/test_pilots.py && python replication/scripts/validate.py"
    return
  fi

  if ! python3 -c "import jsonschema, yaml" >/dev/null 2>&1; then
    printf 'Missing replication dependencies. Run: pip install -r research/requirements.txt\n' >&2
    exit 1
  fi

  python3 replication/scripts/test_validate.py
  python3 replication/scripts/test_pilots.py
  python3 replication/scripts/validate.py
}

case "$mode" in
  docs)
    run_docs
    ;;
  research)
    run_research
    ;;
  scorecard)
    run_scorecard
    ;;
  corpus)
    run_corpus
    ;;
  replication)
    run_replication
    ;;
  experiments)
    run_experiments
    ;;
  all)
    run_docs
    run_research
    run_scorecard
    run_corpus
    run_replication
    run_experiments
    ;;
  *)
    usage
    exit 2
    ;;
esac
