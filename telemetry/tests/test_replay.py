import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from experiments.telemetry_replay import EXPERIMENT, ROOT, run


class ReplayTest(unittest.TestCase):
    def test_current_pipeline_reproduces_per_cue_behavior_and_metrics(self):
        artifact = ROOT / "artifacts" / EXPERIMENT
        with TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "new-run"
            run(run_dir)
            with self.assertRaises(FileExistsError):
                run(run_dir)
            manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
            for name, sha in manifest["outputs_sha256"].items():
                with self.subTest(output=name):
                    self.assertEqual(hashlib.sha256((run_dir / name).read_bytes()).hexdigest(), sha)
            metrics = f"{EXPERIMENT}.json"
            self.assertEqual(json.loads((run_dir / metrics).read_bytes()),
                             json.loads((ROOT / "results" / metrics).read_bytes()))
            generated = (run_dir / "observations.jsonl").read_bytes().splitlines()
            expected = (artifact / "observations.jsonl").read_bytes().splitlines()
            self.assertEqual(list(map(json.loads, generated)), list(map(json.loads, expected)))
            counts = [sum(timing["events_by_family"].values()) for timing in manifest["timings"]]
            self.assertEqual(counts, [68, 2052, 2052, 16388])
            self.assertTrue(all(t["ingest_seconds"] > 0 for t in manifest["timings"]))
