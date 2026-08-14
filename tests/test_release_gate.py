from __future__ import annotations

import json
import os
import unittest
from pathlib import Path

from benchmarks.release_report import render_release_markdown

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "benchmarks" / "releases" / "4.2.3" / "report.json"


@unittest.skipIf(
    os.getenv("LURITH_RELEASE_CHECK_RUNNING") == "1",
    "The candidate report is validated after release evidence is complete.",
)
class ReleaseGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = json.loads(REPORT.read_text(encoding="utf-8"))

    def test_post_bump_release_report_passes_every_gate(self) -> None:
        self.assertEqual("4.2.3", self.report["release"])
        self.assertEqual("pass", self.report["status"])
        self.assertEqual(0, self.report["failed_gates"])
        self.assertTrue(all(gate["passed"] for gate in self.report["gates"]))

    def test_each_gate_has_threshold_subsystem_and_evidence(self) -> None:
        self.assertGreaterEqual(len(self.report["gates"]), 29)
        for gate in self.report["gates"]:
            with self.subTest(gate=gate["gate_id"]):
                self.assertTrue(gate["threshold"])
                self.assertTrue(gate["subsystem"])
                self.assertTrue(gate["evidence"])

    def test_release_report_has_no_combined_obfuscation_score(self) -> None:
        markdown = render_release_markdown(self.report)
        self.assertNotIn("obfuscation score", markdown.lower().replace("no gate uses a combined obfuscation score", ""))
        self.assertIn("29", markdown)


if __name__ == "__main__":
    unittest.main()
