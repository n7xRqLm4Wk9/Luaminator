from __future__ import annotations

import copy
import shutil
import tempfile
import unittest
from pathlib import Path

from benchmarks.corpus import REQUIRED_CATEGORIES, CorpusError, load_corpus
from benchmarks.report import compare_results
from benchmarks.runner import (
    _guard_mutation,
    classify_tamper_for_tests,
    stable_seed,
    write_result,
)

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "benchmarks" / "corpus" / "manifest.json"


def sample(*, returncode: int, stdout: str = "", stderr: str = "", status: str = "completed") -> dict:
    return {
        "status": status,
        "returncode": returncode,
        "stdout": stdout,
        "stderr": stderr,
    }


def result_fixture(compatibility: str = "pass") -> dict:
    execution = {
        "duration_ms": {"median": 2.0},
        "peak_rss_kib": {"median": 1000},
    }
    return {
        "release": "4.2.1",
        "baseline_identity": {
            "engine_fingerprint_sha256": "engine",
            "harness_fingerprint_sha256": "harness",
            "corpus_fingerprint_sha256": "corpus",
        },
        "runtimes": {
            "lua51": {"available": True, "sha256": "lua"},
            "luau": {"available": True, "sha256": "luau"},
        },
        "case_runs": [
            {
                "case_id": "small",
                "dialect": "lua51",
                "categories": ["small-program"],
                "variants": [
                    {
                        "config": "normal",
                        "compatibility": compatibility,
                        "transformation": {
                            "status": "pass",
                            "duration_ms": {"median": 1.0},
                            "metrics": {"output_bytes": 200},
                            "audit": {"failed": False},
                        },
                        "generated_execution": execution,
                    }
                ],
            }
        ],
    }


class BenchmarkCorpusTests(unittest.TestCase):
    def test_fixed_corpus_covers_every_required_category(self) -> None:
        corpus = load_corpus(MANIFEST)
        categories = {category for case in corpus.cases for category in case.categories}
        self.assertTrue(categories >= REQUIRED_CATEGORIES)
        self.assertEqual("4.2.1", corpus.baseline_version)
        self.assertEqual("tamper-vm", corpus.tamper_case)
        self.assertEqual(64, len(corpus.fingerprint))

    def test_changed_corpus_file_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "corpus"
            shutil.copytree(MANIFEST.parent, destination)
            changed = destination / "shared" / "small.lua"
            changed.write_text(changed.read_text(encoding="utf-8") + "-- changed\n", encoding="utf-8")
            with self.assertRaisesRegex(CorpusError, "immutable hash check"):
                load_corpus(destination / "manifest.json")


class SmokeTamperClassificationTests(unittest.TestCase):
    def test_deterministic_seed_is_stable_and_cell_specific(self) -> None:
        first = stable_seed("small", "lua51", "high")
        self.assertEqual(first, stable_seed("small", "lua51", "high"))
        self.assertNotEqual(first, stable_seed("small", "luau", "high"))
        self.assertNotEqual(first, stable_seed("small", "lua51", "very-high"))

    def test_guard_mutation_targets_only_guard_argument(self) -> None:
        source = "local function f(x) return run(123,456,{x},{},{},{},0) end"
        mutated, error = _guard_mutation(source)
        self.assertIsNone(error)
        self.assertEqual("local function f(x) return run(123,((456)+1),{x},{},{},{},0) end", mutated)

    def test_crash_is_never_counted_as_detection(self) -> None:
        classification = classify_tamper_for_tests(
            sample(returncode=-9, status="completed"),
            "ok\n",
            harmful=True,
            detector_enabled=True,
        )
        self.assertEqual("crash", classification)

    def test_targeted_rejection_requires_enabled_detector(self) -> None:
        rejected = sample(returncode=1, stderr="opaque integrity token\n")
        self.assertEqual(
            "correctly detected/rejected",
            classify_tamper_for_tests(rejected, "ok\n", harmful=True, detector_enabled=True),
        )
        self.assertEqual(
            "unrelated failure",
            classify_tamper_for_tests(rejected, "ok\n", harmful=True, detector_enabled=False),
        )

    def test_unchanged_and_wrong_results_are_separate(self) -> None:
        self.assertEqual(
            "accepted unchanged",
            classify_tamper_for_tests(
                sample(returncode=0, stdout="ok\n"),
                "ok\n",
                harmful=True,
                detector_enabled=True,
            ),
        )
        self.assertEqual(
            "wrong result",
            classify_tamper_for_tests(
                sample(returncode=0, stdout="wrong\n"),
                "ok\n",
                harmful=True,
                detector_enabled=True,
            ),
        )


class BenchmarkComparisonTests(unittest.TestCase):
    def test_comparison_keeps_every_cell_and_reports_status_regression(self) -> None:
        baseline = result_fixture()
        candidate = copy.deepcopy(baseline)
        candidate["release"] = "4.2.3"
        candidate["case_runs"][0]["variants"][0]["compatibility"] = "fail"
        comparison = compare_results(baseline, candidate)
        self.assertEqual(1, len(comparison["cells"]))
        self.assertEqual(2, len(comparison["status_regressions"]))
        self.assertTrue(comparison["same_corpus"])
        self.assertTrue(comparison["same_harness"])
        self.assertTrue(comparison["cells"][0]["runtime_comparable"])

    def test_immutable_writer_refuses_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "result.json"
            write_result(path, {"first": True}, refuse_overwrite=True)
            with self.assertRaises(FileExistsError):
                write_result(path, {"first": False}, refuse_overwrite=True)


if __name__ == "__main__":
    unittest.main()
