"""Tests for the reproduction harness and the published-artifact leakage audit."""
from __future__ import annotations

import contextlib
import copy
import io
import json
import subprocess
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


def tampered_manifest(root: str, **changes) -> Path:
    """Copy the committed manifest into `root`, apply dotted changes, point `command` at it."""
    manifest = copy.deepcopy(verify.load_manifest(FIXTURE_MANIFEST))
    for dotted, value in changes.items():
        target = manifest
        *parents, leaf = dotted.split(".")
        for key in parents:
            target = target[key]
        target[leaf] = value
    path = Path(root) / "tampered.yaml"
    if "command" not in changes:
        manifest["command"] = f"python reproduce/verify.py {path}"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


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

    def test_crlf_and_lf_hash_the_same(self) -> None:
        # A Windows checkout has CRLF; CI has LF. Both must match the manifest.
        with tempfile.TemporaryDirectory() as lf_root, tempfile.TemporaryDirectory() as crlf_root:
            (Path(lf_root) / "episode.json").write_bytes(b'{"episode_id": "e-01"}\n')
            (Path(crlf_root) / "episode.json").write_bytes(b'{"episode_id": "e-01"}\r\n')

            self.assertEqual(
                verify.sha256_file(Path(lf_root) / "episode.json"),
                verify.sha256_file(Path(crlf_root) / "episode.json"),
            )
            self.assertEqual(
                verify.directory_digest(Path(lf_root)),
                verify.directory_digest(Path(crlf_root)),
            )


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


class ManifestPathTest(unittest.TestCase):
    """Finding 1: a manifest must not name a file outside the repository."""

    def test_schema_rejects_paths_outside_the_repository(self) -> None:
        for bad in ("../outside.json", "/etc/passwd", "C:/secret/bundle.json", "evaluation/../../x.json"):
            with self.subTest(path=bad):
                manifest = copy.deepcopy(verify.load_manifest(FIXTURE_MANIFEST))
                manifest["bundle"]["path"] = bad

                with tempfile.TemporaryDirectory() as root:
                    path = Path(root) / "bad.yaml"
                    path.write_text(json.dumps(manifest), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        verify.load_manifest(path)

    def test_loader_refuses_a_path_that_escapes_the_repository(self) -> None:
        for bad in ("../outside.json", "/etc/passwd"):
            with self.subTest(path=bad):
                with self.assertRaises(ValueError):
                    verify._repo_path(bad)

    def test_verify_fails_on_an_escaping_manifest_path(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            path = tampered_manifest(root, **{"bundle.path": "../outside.json"})

            self.assertEqual(quiet(verify.main, [str(path)]), 1)


class CodePinningTest(unittest.TestCase):
    """Finding 2: the manifest pins the code, interpreter, and command it claims."""

    def test_records_the_current_commit(self) -> None:
        head = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        self.assertEqual(verify.git_commit(), head)

        # A manifest cannot contain its own commit, so the recorded commit is the
        # parent of the commit that carries it. That is only acceptable while the
        # evaluator tree is unchanged, which is exactly what verify.py checks.
        recorded = verify.load_manifest(FIXTURE_MANIFEST)["code"]["commit"]
        self.assertRegex(recorded, r"^[0-9a-f]{40}$")
        self.assertTrue(
            verify.git_succeeds(["merge-base", "--is-ancestor", recorded, head]),
            f"recorded commit {recorded} is not an ancestor of HEAD",
        )
        self.assertTrue(
            verify.git_succeeds(["diff", "--quiet", recorded, head, "--", "evaluation"]),
            "evaluation/ changed since the recorded commit; re-record the manifest",
        )

    def test_fails_when_the_code_commit_differs(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            path = tampered_manifest(root, **{"code.commit": "0" * 40})

            self.assertEqual(quiet(verify.main, [str(path)]), 1)

    def test_fails_when_the_python_version_is_a_lie(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            path = tampered_manifest(root, **{"environment.python": "0.0.0"})

            self.assertEqual(quiet(verify.main, [str(path)]), 1)

    def test_fails_when_the_command_names_another_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            path = tampered_manifest(
                root, command="python reproduce/verify.py reproduce/manifests/other.yaml"
            )

            self.assertEqual(quiet(verify.main, [str(path)]), 1)

    def test_record_refuses_a_manifest_outside_the_repository(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            path = tampered_manifest(root)

            self.assertEqual(quiet(verify.main, [str(path), "--record", "--force"]), 1)


class GroundTruthCoverageTest(unittest.TestCase):
    """Findings 3 and 4: the gate looks everywhere and fails closed."""

    def test_detects_a_copy_outside_the_named_directory(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            ground_truth = Path(root) / "gt"
            ground_truth.mkdir()
            episode = ground_truth / "e-99.json"
            episode.write_text('{"episode_id": "e-99", "steps": []}', encoding="utf-8")
            published = Path(root) / "paper"
            published.mkdir()
            copy_path = published / "appendix.json"
            copy_path.write_bytes(episode.read_bytes())

            offenders = leakage_audit.find_ground_truth_copies(
                [copy_path], ground_truth, acknowledged=set()
            )

        self.assertEqual(len(offenders), 1)
        self.assertIn("byte-identical", offenders[0])

    def test_detects_a_tracked_copy_when_gt_is_outside_the_repository(self) -> None:
        original_root = leakage_audit.REPO_ROOT
        original_run = leakage_audit.subprocess.run
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            repository = base / "repo"
            ground_truth = base / "gt"
            repository.mkdir()
            ground_truth.mkdir()
            episode = ground_truth / "e-99.json"
            episode.write_text('{"episode_id": "e-99", "steps": []}', encoding="utf-8")
            (repository / "appendix.json").write_bytes(episode.read_bytes())

            def listed(*args, **kwargs):
                return subprocess.CompletedProcess(
                    args=[], returncode=0, stdout="appendix.json\n", stderr=""
                )

            leakage_audit.REPO_ROOT = repository
            leakage_audit.subprocess.run = listed
            try:
                result = leakage_audit.check_published_ground_truth(ground_truth)
            finally:
                leakage_audit.REPO_ROOT = original_root
                leakage_audit.subprocess.run = original_run

        self.assertFalse(result["passed"])
        self.assertIn("byte-identical", result["detail"])

    def test_detects_a_reformatted_ground_truth_copy(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            ground_truth = Path(root) / "gt"
            ground_truth.mkdir()
            (ground_truth / "e-99.json").write_text(
                '{"episode_id": "e-99", "steps": [{"step_id": "s1", "tactic": "Execution"}]}',
                encoding="utf-8",
            )
            pretty = Path(root) / "appendix.json"
            pretty.write_text(
                json.dumps(
                    {"episode_id": "e-99", "steps": [{"step_id": "s1", "tactic": "Execution"}]},
                    indent=2,
                ),
                encoding="utf-8",
            )

            offenders = leakage_audit.find_ground_truth_copies(
                [pretty], ground_truth, acknowledged=set()
            )

        self.assertEqual(len(offenders), 1)
        self.assertIn("episode", offenders[0])

    def test_fails_closed_when_git_is_unavailable(self) -> None:
        original = leakage_audit.subprocess.run

        def unavailable(*args, **kwargs):
            raise OSError("git not found")

        leakage_audit.subprocess.run = unavailable
        try:
            result = leakage_audit.check_published_ground_truth(FIXTURE_GT, [FIXTURE_GT])
            overridden = leakage_audit.check_published_ground_truth(
                FIXTURE_GT, [FIXTURE_GT], allow_unverified_git=True
            )
        finally:
            leakage_audit.subprocess.run = original

        self.assertFalse(result["passed"])
        self.assertTrue(overridden["passed"], overridden["detail"])

    def test_allow_tracked_only_accepts_the_synthetic_fixture(self) -> None:
        result = leakage_audit.check_published_ground_truth(
            FIXTURE_GT, [REPO_ROOT / "evaluation" / "hidden" / "some-dataset"]
        )

        self.assertFalse(result["passed"])
        self.assertIn("synthetic", result["detail"])


class VerifyRobustnessTest(unittest.TestCase):
    """Finding 8: the CLI prints a clean FAIL, never a traceback."""

    def test_a_scorecard_error_is_a_fail_not_a_traceback(self) -> None:
        def broken(*args, **kwargs):
            raise verify.ScorecardError("schema drift")

        original = verify.build_scorecard
        verify.build_scorecard = broken
        try:
            code = quiet(verify.main, [str(FIXTURE_MANIFEST)])
        finally:
            verify.build_scorecard = original

        self.assertEqual(code, 1)

    def test_unreadable_ground_truth_is_a_fail_not_a_traceback(self) -> None:
        def broken(*args, **kwargs):
            raise json.JSONDecodeError("bad json", "<gt>", 0)

        original = verify.load_ground_truth
        verify.load_ground_truth = broken
        try:
            code = quiet(verify.main, [str(FIXTURE_MANIFEST)])
        finally:
            verify.load_ground_truth = original

        self.assertEqual(code, 1)


class PublicationFormatTest(unittest.TestCase):
    """Finding 5: the surfaces a paper is actually published in are scanned."""

    def test_scans_csv_and_tex_publication_formats(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            csv_path = Path(root) / "results.csv"
            csv_path.write_text("step,event,tactic\ns1,m1,Initial Access\n", encoding="utf-8")
            tex_path = Path(root) / "appendix.tex"
            tex_path.write_text("The step m1 covers Initial Access.\n", encoding="utf-8")

            files, oversized = leakage_audit.iter_text_files([Path(root)], excluded=[])
            result = leakage_audit.check_label_pairing(leakage_audit.load_ground_truth(FIXTURE_GT), files)

        self.assertEqual(oversized, [])
        self.assertEqual({path.suffix for path in files}, {".csv", ".tex"})
        self.assertFalse(result["passed"], result["detail"])
        self.assertIn("results.csv:2", result["detail"])

    def test_detects_a_pretty_printed_pairing(self) -> None:
        # Finding 7: a re-serialized GT object keeps `tactic` and `event_ids` on
        # separate lines, which a strictly line-local scan would miss.
        with tempfile.TemporaryDirectory() as root:
            leak = Path(root) / "appendix.json"
            leak.write_text(
                json.dumps({"tactic": "Initial Access", "event_ids": ["m1"]}, indent=2) + "\n",
                encoding="utf-8",
            )
            files, _ = leakage_audit.iter_text_files([Path(root)], excluded=[])

            result = leakage_audit.check_label_pairing(
                leakage_audit.load_ground_truth(FIXTURE_GT), files
            )

        self.assertFalse(result["passed"], result["detail"])
        self.assertIn("appendix.json", result["detail"])

    def test_mentions_far_apart_are_not_a_pairing(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            clean = Path(root) / "notes.md"
            clean.write_text(
                "We score Initial Access.\n" + "\n" * 20 + "The event m1 was observed.\n",
                encoding="utf-8",
            )

            result = leakage_audit.check_label_pairing(
                leakage_audit.load_ground_truth(FIXTURE_GT), [clean]
            )

        self.assertTrue(result["passed"], result["detail"])

    def test_default_targets_cover_the_experiment_surface(self) -> None:
        self.assertIn("experiments", leakage_audit.DEFAULT_TARGETS)

    def test_oversized_files_are_reported_not_silently_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            big = Path(root) / "big.csv"
            big.write_text("step,event,tactic\ns1,m1,Initial Access\n", encoding="utf-8")

            files, oversized = leakage_audit.iter_text_files([Path(root)], excluded=[], max_bytes=4)
            result = leakage_audit.check_scan_coverage(oversized, max_bytes=4)

        self.assertEqual(files, [])
        self.assertEqual(len(oversized), 1)
        self.assertFalse(result["passed"])


if __name__ == "__main__":
    unittest.main()
