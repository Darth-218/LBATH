#!/usr/bin/env python3
"""End-to-end checks for committed replication pilots."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
IOT = ROOT / "replication/doi-10.3390_electronics15122740/experiments/iot-synthetic-stub"
BLOCKED = {
    "genDFIR": ROOT / "replication/arxiv-2409.02572/experiments/gendfir-synthetic-timelines",
    "cyber-defense": ROOT / "replication/arxiv-2604.19533/experiments/cyber-defense-campaigns",
    "excytin": ROOT / "replication/arxiv-2507.14201/experiments/excytin-bench-test",
}


def run_pilot(script: Path, out: Path) -> dict:
    subprocess.run(
        [sys.executable, str(script), "--out", str(out)],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(out.read_text(encoding="utf-8"))


class PilotChecks(unittest.TestCase):
    def test_iot_replication_matches_committed_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "summary.json"
            result = run_pilot(IOT / "replicate.py", out)
        committed = json.loads((IOT / "results" / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(result, committed)
        self.assertEqual(result["pilot"], "iot-synthetic-stub")
        self.assertEqual(result["accuracy"], 0.7834)
        self.assertEqual(result["binary_attack_vs_benign"]["f1"], 0.8333)
        self.assertEqual(result["macro_7way"]["f1"], 0.5437)

    def test_blocked_pilots_match_committed_status(self):
        for name, folder in BLOCKED.items():
            with self.subTest(pilot=name), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / "status.json"
                result = run_pilot(folder / "run.py", out)
                committed = json.loads((folder / "results" / "status.json").read_text(encoding="utf-8"))
                self.assertEqual(result, committed)
                self.assertEqual(result["outcome"], "blocked")
                self.assertTrue(result["comparison"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
