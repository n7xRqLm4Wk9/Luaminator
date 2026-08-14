from __future__ import annotations

import unittest

from benchmarks.structural_runner import STRUCTURAL_SOURCE
from benchmarks.tamper_capture import TamperScenario, capture_vm
from structural_analyzer import analyze_structure


class StructuralAnalyzerTests(unittest.TestCase):
    def test_recovers_existing_profile_families_from_emitted_source_only(self) -> None:
        scenarios = (
            TamperScenario("classic", "high", 431030, "test", "classic"),
            TamperScenario("balanced", "high", 431040, "test", "balanced"),
            TamperScenario("packed", "high", 431050, "test", "packed"),
        )
        expected = {
            "classic": ("linear", False),
            "balanced": ("binary", False),
            "packed": ("bucket", True),
        }
        for scenario in scenarios:
            with self.subTest(family=scenario.vm_family):
                capture = capture_vm(scenario, "lua51", STRUCTURAL_SOURCE)
                recovered = analyze_structure(capture.source)
                self.assertEqual(expected[scenario.vm_family], (recovered.dispatcher, recovered.packed))
                self.assertEqual(tuple(capture.function.code), recovered.code_words)
                self.assertEqual(len(capture.function.program.constants), len(recovered.constants))
                self.assertEqual(tuple(capture.function.program.constants[:2]), recovered.constants[:2])
                self.assertTrue(all(value.startswith("tonumber(") for value in recovered.constants[2:]))
                self.assertEqual(1, recovered.wrapper_function_count)
                self.assertFalse(recovered.findings)

    def test_staged_auto_profile_creates_a_second_canonical_form(self) -> None:
        analyses = []
        for seed in range(431010, 431014):
            capture = capture_vm(
                TamperScenario(f"high-{seed}", "high", seed, "test"),
                "lua51",
                STRUCTURAL_SOURCE,
            )
            analyses.append(analyze_structure(capture.source))
        self.assertEqual(4, len({analysis.raw_fingerprint for analysis in analyses}))
        self.assertEqual(2, len({analysis.canonical_fingerprint for analysis in analyses}))
        self.assertTrue(all(analysis.instruction_boundaries for analysis in analyses))
        self.assertTrue(all(analysis.basic_blocks for analysis in analyses))

    def test_non_vm_source_is_reported_as_unrecovered_not_crashed(self) -> None:
        analysis = analyze_structure("local value=1\nreturn value\n")
        self.assertIsNone(analysis.dispatcher)
        self.assertEqual(0, len(analysis.instructions))
        self.assertIn("runtime structure not recovered", analysis.findings)


if __name__ == "__main__":
    unittest.main()
