"""Tests for the reproduction harness and the published-artifact leakage audit."""
from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPRODUCE_DIR = TESTS_DIR.parent
REPO_ROOT = REPRODUCE_DIR.parent

if str(REPRODUCE_DIR) not in sys.path:
    sys.path.insert(0, str(REPRODUCE_DIR))

import leakage_audit  # noqa: E402
import verify  # noqa: E402

FIXTURE_MANIFEST = REPRODUCE_DIR / "manifests" / "evaluator-fixture.yaml"
FIXTURE_GT = REPO_ROOT / "evaluation" / "tests" / "fixtures" / "gt"


def quiet(function, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return function(*args, **kwargs)


class DirectoryDigestTest(unittest.TestCase):
    def test_ignores_file_order_and_pycache(self) -> None:
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            for root, names in ((first, ("a.json", "b.json")), (second, ("b.json", "a.json"))):
                for name in names:
                    (Path(root) / name).write_text(name, encoding="utf-8")
            (Path(second) / "__pycache__").mkdir()
            (Path(second) / "__pycache__" / "x.pyc").write_text("noise", encoding="utf-8")

            self.assertEqual(verify.directory_digest(Path(first)), verify.directory_digest(Path(second)))

    def test_detects_content_change(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            episode = Path(root) / "e-01.json"
            episode.write_text('{"episode_id": "e-01"}', encoding="utf-8")
            before = verify.directory_digest(Path(root))

            episode.write_text('{"episode_id": "e-01", "steps": []}', encoding="utf-8")

            self.assertNotEqual(before, verify.directory_digest(Path(root)))


class CanonicalScorecardTest(unittest.TestCase):
    def test_ignores_generated_at_only(self) -> None:
        base = {"aggregate": {"score": 1.0}, "audit": {"generated_at": "2026-01-01T00:00:00Z"}}
        later = {"aggregate": {"score": 1.0}, "audit": {"generated_at": "2026-12-02T00:00:00Z"}}

        self.assertEqual(verify.scorecard_sha256(base), verify.scorecard_sha256(later))

    def test_detects_a_changed_metric(self) -> None:
        base = {"aggregate": {"score": 1.0}, "audit": {"generated_at": "2026-01-01T00:00:00Z"}}
        changed = {"aggregate": {"score": 0.9}, "audit": {"generated_at": "2026-01-01T00:00:00Z"}}

        self.assertNotEqual(verify.scorecard_sha256(base), verify.scorecard_sha256(changed))


class VerifyTest(unittest.TestCase):
    def test_committed_manifest_matches_schema(self) -> None:
        manifest = verify.load_manifest(FIXTURE_MANIFEST)

        self.assertEqual(manifest["experiment_id"], "E900-evaluator-fixture")
        self.assertEqual(manifest["bundle"]["path"], "evaluation/tests/fixtures/mini_bundle.json")

    def test_reproduces_the_committed_fixture_scorecard(self) -> None:
        self.assertEqual(quiet(verify.main, [str(FIXTURE_MANIFEST)]), 0)

    def test_fails_when_the_bundle_hash_is_wrong(self) -> None:
        manifest = verify.load_manifest(FIXTURE_MANIFEST)
        manifest["bundle"]["sha256"] = "1" * 64

        with tempfile.TemporaryDirectory() as root:
            tampered = Path(root) / "tampered.yaml"
            # YAML is a superset of JSON, so the tampered copy loads unchanged.
            tampered.write_text(json.dumps(manifest), encoding="utf-8")
            self.assertEqual(quiet(verify.main, [str(tampered)]), 1)

    def test_fails_when_the_expected_scorecard_is_wrong(self) -> None:
        manifest = verify.load_manifest(FIXTURE_MANIFEST)
        manifest["scorecard"]["sha256"] = "2" * 64

        with tempfile.TemporaryDirectory() as root:
            tampered = Path(root) / "tampered.yaml"
            tampered.write_text(json.dumps(manifest), encoding="utf-8")
            self.assertEqual(quiet(verify.main, [str(tampered)]), 1)

    def test_record_refuses_to_overwrite_an_accepted_manifest(self) -> None:
        self.assertEqual(quiet(verify.main, [str(FIXTURE_MANIFEST), "--record"]), 1)


class LeakageAuditTest(unittest.TestCase):
    def setUp(self) -> None:
        self.episodes = leakage_audit.load_ground_truth(FIXTURE_GT)

    def test_detects_a_published_label_pairing(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            leak = Path(root) / "notes.md"
            leak.write_text("The event m1 belongs to Initial Access.\n", encoding="utf-8")

            result = leakage_audit.check_label_pairing(self.episodes, [leak])

        self.assertFalse(result["passed"])
        self.assertIn("notes.md:1", result["detail"])

    def test_a_tactic_name_on_its_own_is_not_a_leak(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            clean = Path(root) / "notes.md"
            clean.write_text("We score Initial Access and Credential Access tactics.\n", encoding="utf-8")

            result = leakage_audit.check_label_pairing(self.episodes, [clean])

        self.assertTrue(result["passed"], result["detail"])

    def test_identifier_boundaries_are_respected(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            near_miss = Path(root) / "notes.md"
            near_miss.write_text("The event m10 belongs to Initial Access.\n", encoding="utf-8")

            result = leakage_audit.check_label_pairing(self.episodes, [near_miss])

        self.assertTrue(result["passed"], result["detail"])

    def test_tracked_fixture_ground_truth_fails_closed(self) -> None:
        # The synthetic fixture is legitimately in git, but only an explicit
        # acknowledgement may pass the check.
        unacknowledged = leakage_audit.check_published_ground_truth(FIXTURE_GT)
        acknowledged = leakage_audit.check_published_ground_truth(
            FIXTURE_GT, [FIXTURE_GT]
        )

        self.assertFalse(unacknowledged["passed"])
        self.assertTrue(acknowledged["passed"], acknowledged["detail"])


if __name__ == "__main__":
    unittest.main()
