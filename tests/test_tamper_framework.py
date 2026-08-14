from __future__ import annotations

import random
import unittest
from pathlib import Path

from benchmarks.tamper_capture import SCENARIOS, TAMPER_EXPECTED_STDOUT, TAMPER_SOURCE, capture_vm
from benchmarks.tamper_mutations import MUTATIONS, _split_table
from benchmarks.tamper_report import compare_tamper_results
from benchmarks.tamper_runner import classify_mutation_for_tests
from lurith import get_config
from lurith.function_vm import virtualize_annotated_functions
from lurith.syntax import analyze_syntax, require_valid_syntax

ROOT = Path(__file__).resolve().parents[1]


class TamperCaptureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.medium = capture_vm(SCENARIOS[2], "lua51")
        cls.high = capture_vm(SCENARIOS[3], "lua51")
        cls.very_high = capture_vm(SCENARIOS[4], "lua51")

    def test_capture_is_observational_and_does_not_change_generated_source(self) -> None:
        scenario = SCENARIOS[2]
        config = get_config(scenario.config)
        tree = require_valid_syntax(TAMPER_SOURCE, "lua51")
        ordinary = virtualize_annotated_functions(
            TAMPER_SOURCE,
            tree,
            random.Random(scenario.seed),
            anti_tamper_mode=config.anti_tamper_mode,
            polymorphism_level=config.vm_polymorphism_level,
            superinstruction_level=config.superinstruction_level,
        )
        self.assertEqual(ordinary.source, self.medium.source)
        self.assertEqual(ordinary.profile, self.medium.result.profile)

    def test_fixed_scenarios_cover_integrity_and_representations(self) -> None:
        self.assertEqual("once", self.medium.anti_tamper_mode)
        self.assertEqual("sampled", self.high.anti_tamper_mode)
        self.assertEqual("always", self.very_high.anti_tamper_mode)
        self.assertFalse(self.medium.require_profile().packed_bytecode)
        self.assertTrue(self.high.require_profile().packed_bytecode)
        self.assertTrue(self.very_high.require_profile().packed_bytecode)

    def test_every_applicable_mutation_is_deterministic_changed_and_valid(self) -> None:
        for capture in (self.medium, self.high):
            for spec in MUTATIONS:
                with self.subTest(scenario=capture.scenario.scenario_id, mutation=spec.mutation_id):
                    first = spec.apply(capture)
                    second = spec.apply(capture)
                    if first is None or second is None:
                        self.assertIsNone(first)
                        self.assertIsNone(second)
                        continue
                    self.assertNotEqual(capture.source, first.source)
                    self.assertEqual(first.source, second.source)
                    self.assertFalse(analyze_syntax(first.source, capture.dialect).has_errors)

    def test_post_verification_schedule_is_explicit(self) -> None:
        mutation = next(spec for spec in MUTATIONS if spec.mutation_id == "uncanaried-constant-after-verification")
        medium = mutation.apply(self.medium)
        high = mutation.apply(self.high)
        very_high = mutation.apply(self.very_high)
        assert medium is not None and high is not None and very_high is not None
        self.assertIsNone(medium.expected_detector)
        self.assertIsNone(high.expected_detector)
        self.assertEqual("full program checksum", very_high.expected_detector)

    def test_required_mutation_categories_are_present(self) -> None:
        categories = {spec.category for spec in MUTATIONS}
        self.assertTrue(
            {
                "bootstrap-data",
                "manifest-values",
                "handles",
                "guard-tokens",
                "sentinels",
                "constant-canaries",
                "packed-bytecode",
                "opcode-mappings",
                "dispatcher-state",
                "integrity-data",
                "decoded-cache",
                "vm-state",
                "generated-metadata",
            }
            <= categories
        )


class TamperClassificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.capture = capture_vm(SCENARIOS[4], "lua51")

    def classify(
        self,
        *,
        status: str = "completed",
        returncode: int | None = 0,
        stdout: str = TAMPER_EXPECTED_STDOUT,
        stderr: str = "",
        harmful: bool = True,
        expected_detector: str | None = None,
    ) -> dict:
        return classify_mutation_for_tests(
            capture=self.capture,
            status=status,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            harmful=harmful,
            expected_detector=expected_detector,
        )

    def test_crash_is_not_detection(self) -> None:
        result = self.classify(returncode=-9, stdout="", stderr="")
        self.assertEqual("crash", result["outcome"])
        self.assertIsNone(result["observed_detector"])

    def test_generic_lua_error_is_crash_not_detection(self) -> None:
        result = self.classify(returncode=1, stdout="", stderr="attempt to index nil")
        self.assertEqual("crash", result["outcome"])

    def test_opaque_integrity_token_has_exact_attribution(self) -> None:
        token = self.capture.require_profile().error_tokens[3]
        result = self.classify(
            returncode=1,
            stdout="",
            stderr=f"<script>:1: {token}\n",
            expected_detector="decoded-code sentinel",
        )
        self.assertEqual("correctly detected/rejected", result["outcome"])
        self.assertEqual("decoded-code sentinel", result["observed_detector"])
        self.assertTrue(result["detector_attribution_matches"])

    def test_benign_rejection_is_false_positive(self) -> None:
        token = self.capture.require_profile().error_tokens[3]
        result = self.classify(
            returncode=1,
            stdout="",
            stderr=token,
            harmful=False,
            expected_detector="full program checksum",
        )
        self.assertEqual("unrelated failure", result["outcome"])
        self.assertTrue(result["false_positive"])

    def test_accepted_and_wrong_results_are_separate(self) -> None:
        self.assertEqual("accepted unchanged", self.classify()["outcome"])
        self.assertEqual("wrong result", self.classify(stdout="changed\n")["outcome"])


class TamperUtilityTests(unittest.TestCase):
    def test_table_splitter_preserves_nested_commas_and_escaped_strings(self) -> None:
        self.assertEqual(
            ["{1,2}", '"a,b\\"c"', "(3+4)", "[5]=6"],
            _split_table('{{1,2},"a,b\\"c",(3+4),[5]=6}'),
        )

    def test_comparison_never_ranks_crash_as_detection(self) -> None:
        baseline = {
            "release": "4.2.1",
            "mutations": [
                {
                    "scenario_id": "s",
                    "dialect": "lua51",
                    "mutation_id": "m",
                    "category": "vm-state",
                    "harmful": True,
                    "outcome": "crash",
                    "observed_detector": None,
                }
            ],
        }
        candidate = {
            "release": "4.2.3",
            "mutations": [
                {
                    **baseline["mutations"][0],
                    "outcome": "correctly detected/rejected",
                    "observed_detector": "stack invariant",
                }
            ],
        }
        comparison = compare_tamper_results(baseline, candidate)
        self.assertEqual(1, comparison["improved_cells"])
        self.assertEqual(0, comparison["regressed_cells"])


if __name__ == "__main__":
    unittest.main()
