from __future__ import annotations

import unittest
from dataclasses import asdict

from audit_output import audit_corpus, audit_source
from benchmarks.audit_runner import compare_audit_results
from benchmarks.structural_runner import STRUCTURAL_SOURCE
from benchmarks.tamper_capture import TamperScenario, capture_vm


class CorpusAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.first = capture_vm(
            TamperScenario("first", "high", 481010, "audit"),
            "lua51",
            STRUCTURAL_SOURCE,
        )
        cls.second = capture_vm(
            TamperScenario("second", "high", 481011, "audit"),
            "lua51",
            STRUCTURAL_SOURCE,
        )

    def test_single_report_has_feature_measurements_without_score(self) -> None:
        report = audit_source(self.first.source)
        record = asdict(report)
        self.assertTrue(report.structural_runtime_recovered)
        self.assertGreater(report.recovered_instruction_boundaries, 0)
        self.assertGreater(report.identifier_entropy_bits, 0)
        self.assertNotIn("score", record)
        self.assertNotIn("obfuscation_score", record)

    def test_corpus_report_measures_similarity_and_profile_fingerprints(self) -> None:
        report = audit_corpus(
            [self.first.source, self.second.source],
            labels=["high", "high"],
            bootstrap_sources=[self.first.prelude or "", self.second.prelude or ""],
        )
        self.assertEqual(2, report.samples)
        self.assertEqual(1.0, report.structural_runtime_recovery_rate)
        self.assertIsNotNone(report.mean_token_shingle_similarity)
        self.assertIsNotNone(report.mean_bootstrap_similarity)
        self.assertGreaterEqual(report.profile_feature_fingerprints, 1)

    def test_comparison_keeps_feature_deltas_separate(self) -> None:
        features = {
            "dispatcher_variance": {"direct_recovery_rate": 1.0},
            "opcode_recovery": {"used_mean": 0.9, "all_handlers_mean": 0.6},
            "constant_recovery": {"direct_record_mean": 0.5, "final_straightforward_fixed_rate": 0.0},
            "metadata_recovery": {"record_roles_mean": 0.9},
            "bootstrap_similarity": {"bootstrap_shape_recovery": 1.0},
            "instruction_pattern_similarity": {"instruction_boundary_recovery": 1.0, "control_flow_recovery": 1.0},
        }
        baseline = {"features": features}
        candidate = {"features": {group: dict(values) for group, values in features.items()}}
        candidate["features"]["opcode_recovery"]["used_mean"] = 0.7
        comparison = compare_audit_results(baseline, candidate)
        self.assertEqual(9, len(comparison["cells"]))
        used = next(cell for cell in comparison["cells"] if cell["feature"] == "used_opcodes")
        self.assertAlmostEqual(-0.2, used["delta"])


if __name__ == "__main__":
    unittest.main()
