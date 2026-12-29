#!/usr/bin/env python3
"""Record the blocked disposition of the Cyber Defense Benchmark pilot."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def build_status() -> dict:
    return {
        "pilot": "cyber-defense-campaigns",
        "outcome": "blocked",
        "upstream": {
            "repository": "https://github.com/simbianai/cyber_defense_benchmark",
            "commit": "e8b86d01ccefe338d455e61505ca285943635b27",
            "license": "MIT (upstream LICENSE at pinned commit)",
        },
        "inspection": (
            "The pinned repository publishes the harness/scorer code and a bundled sample archive, "
            "but its README states the full multi-seed benchmark dataset is distributed separately "
            "and that hunts require a LiteLLM provider API key. The bundled sample is a single smoke "
            "payload, upstream's API-key-free tests exercise gym/scorer mechanics only, no recorded "
            "hunt/replay trace for the reported 859 runs is published, and the campaign generator is "
            "not part of the public repository."
        ),
        "reported_claims": {
            "claude_opus_4_6_coverage_score": "0.55 +/- 0.05",
            "malicious_flags_found": "4.48% +/- 1.40%",
            "operational_bar": "No evaluated model reached >=50% recall on every ATT&CK tactic; no model completed a hunt",
        },
        "missing_resources": [
            "Full 26-campaign multi-seed benchmark dataset is gated/distributed separately by the authors (research@simbian.ai), not included in the public repository.",
            "Approved frontier-model backend and API credentials for the reported Claude/GPT/Gemini/Kimi/Qwen/DeepSeek hunts are unavailable; model-backed runs depend on #59 and paid calls are disallowed here.",
            "No public recorded hunt/replay trace corresponding to the reported 859 runs is available for an offline replay comparison.",
        ],
        "comparison": (
            "No replication run was executed: the paper's 0.55 +/- 0.05 Coverage Score, 4.48% +/- "
            "1.40% malicious-flag rate, and operational-bar findings require model-backed hunts on "
            "the full benchmark campaigns. Upstream smoke tests on the bundled sample exercise "
            "gym/scorer mechanics without API keys but do not measure contributor-model coverage "
            "and cannot produce a comparison to the reported 26-campaign result; no sample-level "
            "fake/replay pilot is claimed as a result."
        ),
        "deviations": [
            "Classified as protocol-only/blocked instead of direct because the full dataset and model-backed path are not available offline.",
            "The public sample plus fake/replay smoke option was not claimed as an attempted replication because it cannot compare to the reported model-backed coverage claim.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parent / "results" / "status.json",
    )
    args = parser.parse_args()
    status = build_status()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(status, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(status, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
