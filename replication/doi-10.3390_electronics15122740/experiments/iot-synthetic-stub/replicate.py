#!/usr/bin/env python3
"""Deterministic offline replication of the Agentic IoT security stub harness."""
from __future__ import annotations

import argparse
import json
import random
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

ATTACK_FAMILIES = ["benign", "ddos", "recon", "injection", "exfil", "brute-force", "mqtt-mitm"]
REPORTED_ACCURACY = 0.78
REPORTED_F1 = 0.83


@dataclass
class FlowRow:
    src_ip: str
    dst_ip: str
    dst_port: int
    proto: str
    pkts_per_min: int
    avg_payload_entropy: float
    peer_count: int
    label: str


def synth_row(rng: random.Random) -> FlowRow:
    label = rng.choices(ATTACK_FAMILIES, weights=[0.6, 0.08, 0.06, 0.06, 0.05, 0.08, 0.07])[0]
    base_proto = rng.choice(["mqtt", "coap", "http", "modbus"])
    if label == "benign":
        return FlowRow(
            src_ip=f"10.0.{rng.randint(0, 9)}.{rng.randint(2, 200)}",
            dst_ip="10.0.1.1",
            dst_port=1883 if base_proto == "mqtt" else 80,
            proto=base_proto,
            pkts_per_min=rng.randint(5, 50),
            avg_payload_entropy=rng.uniform(2.0, 5.5),
            peer_count=rng.randint(1, 3),
            label=label,
        )
    base_pkts = 30
    entropy = 4.5
    if label == "ddos":
        base_pkts = rng.randint(2000, 8000)
        entropy = 1.5
    elif label == "recon":
        base_pkts = rng.randint(50, 200)
        entropy = rng.uniform(2.0, 4.0)
    elif label == "injection":
        entropy = rng.uniform(6.5, 7.95)
        base_pkts = rng.randint(40, 120)
    elif label == "exfil":
        entropy = rng.uniform(7.0, 7.9)
        base_pkts = rng.randint(20, 60)
    elif label == "brute-force":
        base_pkts = rng.randint(150, 800)
        entropy = rng.uniform(3.0, 5.0)
    elif label == "mqtt-mitm":
        base_pkts = rng.randint(30, 90)
        entropy = rng.uniform(4.0, 6.0)
    return FlowRow(
        src_ip=f"10.0.{rng.randint(0, 9)}.{rng.randint(2, 200)}",
        dst_ip="10.0.1.1",
        dst_port=1883 if base_proto == "mqtt" else 80,
        proto=base_proto,
        pkts_per_min=base_pkts,
        avg_payload_entropy=entropy,
        peer_count=rng.randint(1, 5),
        label=label,
    )


def generate_rows(n: int, seed: int = 7) -> list[FlowRow]:
    rng = random.Random(seed)
    return [synth_row(rng) for _ in range(n)]


def heuristic_label(row: FlowRow) -> str:
    if row.pkts_per_min > 1500:
        return "ddos"
    if row.avg_payload_entropy > 7.5:
        return "exfil" if row.pkts_per_min < 100 else "injection"
    if row.pkts_per_min > 120 and row.avg_payload_entropy < 5.5:
        return "brute-force"
    if row.pkts_per_min > 50 and row.peer_count >= 3:
        return "recon"
    if row.proto == "mqtt" and 4.0 <= row.avg_payload_entropy <= 6.0 and row.pkts_per_min > 25:
        return "mqtt-mitm"
    return "benign"


def _prf(tp: int, fp: int, fn: int) -> dict[str, float]:
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"precision": precision, "recall": recall, "f1": f1}


def metrics(rows: list[FlowRow]) -> dict:
    gold = [row.label for row in rows]
    pred = [heuristic_label(row) for row in rows]
    correct = sum(g == p for g, p in zip(gold, pred))
    total = len(rows)

    binary_tp = sum(g != "benign" and p != "benign" for g, p in zip(gold, pred))
    binary_fp = sum(g == "benign" and p != "benign" for g, p in zip(gold, pred))
    binary_fn = sum(g != "benign" and p == "benign" for g, p in zip(gold, pred))
    binary = _prf(binary_tp, binary_fp, binary_fn)

    per_family = {}
    f1_values = []
    precision_values = []
    recall_values = []
    for family in ATTACK_FAMILIES:
        tp = sum(g == family and p == family for g, p in zip(gold, pred))
        fp = sum(g != family and p == family for g, p in zip(gold, pred))
        fn = sum(g == family and p != family for g, p in zip(gold, pred))
        scores = _prf(tp, fp, fn)
        per_family[family] = {
            "gold": sum(g == family for g in gold),
            "precision": round(scores["precision"], 4),
            "recall": round(scores["recall"], 4),
            "f1": round(scores["f1"], 4),
        }
        precision_values.append(scores["precision"])
        recall_values.append(scores["recall"])
        f1_values.append(scores["f1"])

    accuracy = correct / total if total else 0.0
    macro_precision = sum(precision_values) / len(precision_values)
    macro_recall = sum(recall_values) / len(recall_values)
    macro_f1 = sum(f1_values) / len(f1_values)
    return {
        "rows": total,
        "accuracy": round(accuracy, 4),
        "binary_attack_vs_benign": {k: round(v, 4) for k, v in binary.items()},
        "macro_7way": {
            "precision": round(macro_precision, 4),
            "recall": round(macro_recall, 4),
            "f1": round(macro_f1, 4),
        },
        "per_family": per_family,
        "prediction_counts": dict(sorted(Counter(pred).items())),
    }


def build_summary(rows_count: int, seed: int) -> dict:
    result = metrics(generate_rows(rows_count, seed))
    return {
        "pilot": "iot-synthetic-stub",
        "upstream": {
            "repository": "https://github.com/vnageshwaran-de/agentic-iot-security",
            "commit": "99203687811e7d0434dbf8082abdd36324879d19",
            "license": "MIT",
        },
        "seed": seed,
        "model": "deterministic-stub",
        **result,
        "reported_in_paper": {"accuracy": REPORTED_ACCURACY, "binary_f1": REPORTED_F1},
        "comparison": {
            "accuracy_delta": round(result["accuracy"] - REPORTED_ACCURACY, 4),
            "binary_f1_delta": round(result["binary_attack_vs_benign"]["f1"] - REPORTED_F1, 4),
            "note": (
                "Paper reports rounded deterministic-stub sanity-check values; this run reimplements "
                "the pinned upstream generator/heuristic. It is harness validation, not LLM capability."
            ),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rows", type=int, default=5000)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parent / "results" / "summary.json",
    )
    args = parser.parse_args()
    if args.rows < 1:
        parser.error("--rows must be positive")
    summary = build_summary(args.rows, args.seed)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
