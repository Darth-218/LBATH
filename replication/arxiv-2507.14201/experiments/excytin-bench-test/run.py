#!/usr/bin/env python3
"""Record the blocked disposition of the ExCyTIn-Bench replication pilot."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def build_status() -> dict:
    return {
        "pilot": "excytin-bench-test",
        "outcome": "blocked",
        "upstream": {
            "repository": "https://github.com/microsoft/SecRL",
            "commit": "a1b234f7a846133f08b7b5e1614c5c63b96f3b5c",
            "license": "MIT",
            "corpus_locator_note": (
                "The corpus records https://github.com/microsoft/ExCyTIn-Bench, which returned "
                "'Repository not found' via git ls-remote on 2026-12-29; the paper's proceedings "
                "record links to microsoft/SecRL, whose HEAD was pinned for this probe."
            ),
        },
        "inspection": (
            "The upstream SecRL repository publishes the benchmark code and question split, but "
            "its README requires downloading data_anonymized.tar.gz from Hugging Face, creating "
            "eight MySQL 9.0 Docker containers (about 10 GB disk), and configuring model API keys "
            "before running even the baseline."
        ),
        "reported_claims": {
            "best_average_reward": "0.606 (Claude-Opus-4.5)",
            "query_success_reward_correlation": "r=0.86",
        },
        "missing_resources": [
            "The recorded corpus repository URL is unavailable; the located replacement repository is pinned as microsoft/SecRL.",
            "The anonymized MySQL fixture (data_anonymized.tar.gz, about 10 GB) has not been approved or fetched for this offline workspace.",
            "Docker/MySQL 9.0 runtime and an approved model/API backend are unavailable; model-backed runs depend on #59 and paid calls are disallowed here.",
        ],
        "comparison": (
            "No replication run was executed: the paper's 0.606 average reward and r=0.86 "
            "query-success/reward correlation require the 8-incident MySQL fixture and model-backed "
            "SQL investigation runs. No offline result is substituted for the reported values."
        ),
        "deviations": [
            "Updated the upstream locator from the unavailable corpus URL to microsoft/SecRL after confirming the replacement repository.",
            "Classified as protocol-only/blocked instead of direct because the database fixture, container runtime, and model backend are unavailable offline.",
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
