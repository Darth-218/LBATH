import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from experiments.telemetry_replay import EXPERIMENT, ROOT, run


class ReplayTest(unittest.TestCase):
    def test_fresh_replay_matches_frozen_per_cue_results_and_transfer_table(self):
        artifact = ROOT / "artifacts" / EXPERIMENT
        frozen = json.loads((artifact / "manifest.json").read_text(encoding="utf-8"))
        with TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "new-run"
            run(run_dir)
            with self.assertRaises(FileExistsError):
                run(run_dir)
            manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
            for key in ("experiment", "generator_version", "splits", "split_seeds", "data", "inputs_sha256"):
                self.assertEqual(manifest[key], frozen[key], key)
            for name, sha in frozen["outputs_sha256"].items():
                with self.subTest(output=name):
                    expected = (artifact if name == "observations.jsonl" else ROOT / "results") / name
                    self.assertEqual(hashlib.sha256(expected.read_bytes()).hexdigest(), sha)
                    self.assertEqual((run_dir / name).read_bytes(), expected.read_bytes())
            counts = [sum(timing["events_by_family"].values()) for timing in manifest["timings"]]
            self.assertEqual(counts, [68, 2052, 2052, 16388])
            self.assertTrue(all(t["ingest_seconds"] > 0 for t in manifest["timings"]))
