from __future__ import annotations

import unittest
from pathlib import Path

from complexity_audit import run_complexity_audit

ROOT = Path(__file__).resolve().parents[1]


class ComplexityAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = run_complexity_audit(ROOT)

    def test_no_unused_configuration_or_exact_function_duplicates_remain(self) -> None:
        configuration = self.report["configuration_usage"]
        self.assertEqual([], configuration["unused_obfuscation_fields"])
        self.assertEqual([], configuration["unused_profile_fields"])
        self.assertEqual([], self.report["duplicate_function_bodies"])

    def test_no_tests_match_audited_implementation_layout_patterns(self) -> None:
        self.assertEqual([], self.report["implementation_test_patterns"])

    def test_every_subsystem_documents_value_cost_decision_and_limit(self) -> None:
        self.assertGreaterEqual(len(self.report["subsystems"]), 10)
        for subsystem in self.report["subsystems"]:
            with self.subTest(subsystem=subsystem["subsystem"]):
                for key in (
                    "protects",
                    "attacks_or_failures",
                    "measured_benefit",
                    "cost",
                    "decision",
                    "limitation",
                ):
                    self.assertTrue(subsystem[key])


if __name__ == "__main__":
    unittest.main()
