#!/usr/bin/env python3
"""Record the blocked disposition of the GenDFIR replication pilot."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def build_status() -> dict:
    return {
        "pilot": "gendfir-synthetic-timelines",
        "outcome": "blocked",
        "upstream": {
            "repository": "https://github.com/GenDFIR/GenDFIR",
            "commit": "cadb3b0d8d9da57529f2e134b63f42c8e470b137",
            "license": "unverified (no LICENSE file in upstream repository at pinned commit)",
        },
        "inspection": (
            "At the pinned commit the repository contains synthetic scenario descriptions, "
            "knowledge-base PDFs, generated timeline reports, metric CSVs, and two image-metadata "
            "scripts, but no RAG implementation, prompts, embedding/model configuration, or "
            "reproducible evaluation harness."
        ),
        "reported_claims": {
            "accuracy": "95.52%",
            "relevance": "94.51%",
            "exact_match": "100%",
            "top_k_retrieval": "100%",
            "overall_performance": "97.51%",
        },
        "missing_resources": [
            "Upstream RAG pipeline code and prompt templates are not published in the repository.",
            "Pinned Llama 3.1 8B and mxbai-embed-large runtime profiles plus approved compute are unavailable in this offline workspace.",
            "No judged machine-readable evaluation harness mapping public answers/reports to the paper's aggregate metrics.",
        ],
        "comparison": (
            "No replication run was executed: the paper's 95.52% accuracy, 94.51% relevance, "
            "100% exact-match/top-K, and 97.51% overall figures cannot be reproduced from the "
            "published artifacts without the RAG pipeline and model configuration. No substitute "
            "result was fabricated."
        ),
        "deviations": [
            "Classified as protocol-only/blocked instead of direct after inspecting the pinned repository.",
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
