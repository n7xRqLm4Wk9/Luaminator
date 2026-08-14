from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from benchmarks.structural_runner import STRUCTURAL_SOURCE, _score
from benchmarks.tamper_capture import TamperScenario, capture_vm
from lurith import Obfuscator


class StagedVmTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.auto = capture_vm(
            TamperScenario("auto", "high", 432005, "matched auto", "auto"),
            "lua51",
            STRUCTURAL_SOURCE,
        )
        cls.staged = capture_vm(
            TamperScenario("staged", "high", 432005, "matched staged", "staged"),
            "lua51",
            STRUCTURAL_SOURCE,
        )

    def test_staged_family_changes_execution_organization_not_bytecode(self) -> None:
        self.assertEqual(self.auto.function.code, self.staged.function.code)
        self.assertEqual(self.auto.function.program.constants, self.staged.function.program.constants)
        self.assertEqual(self.auto.opcodes, self.staged.opcodes)
        self.assertEqual("inline", self.auto.require_profile().execution_style)
        self.assertEqual("staged", self.staged.require_profile().execution_style)
        self.assertIn("execution:staged", self.staged.result.profile or "")

    def test_frozen_structural_analyzer_recovers_less_staged_handler_semantics(self) -> None:
        auto_score = _score(self.auto)
        staged_score = _score(self.staged)
        self.assertGreater(auto_score["scores"]["used_opcode_meanings"], 0.9)
        self.assertLessEqual(staged_score["scores"]["used_opcode_meanings"], 0.65)
        self.assertLessEqual(staged_score["scores"]["all_handler_meanings"], 0.42)
        self.assertNotEqual(
            auto_score["recovered"]["canonical_fingerprint"],
            staged_score["recovered"]["canonical_fingerprint"],
        )
        self.assertEqual(1.0, staged_score["scores"]["instruction_boundaries_exact"])
        self.assertEqual(1.0, staged_score["scores"]["control_flow_edges"])

    def test_staged_output_is_valid_for_lua_and_luau(self) -> None:
        for dialect in ("lua51", "luau"):
            with self.subTest(dialect=dialect):
                result = Obfuscator("high", dialect, seed=432005, vm_family="staged").obfuscate(STRUCTURAL_SOURCE)
                self.assertTrue(result.syntax_validated)
                self.assertIn("execution:staged", result.vm_profile or "")

    @unittest.skipUnless(shutil.which("lua"), "Lua interpreter is not installed")
    def test_staged_runtime_matches_original(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root / "original.lua"
            output = root / "staged.lua"
            original.write_text(STRUCTURAL_SOURCE, encoding="utf-8")
            result = Obfuscator("high", "lua51", seed=432005, vm_family="staged").obfuscate(STRUCTURAL_SOURCE)
            output.write_text(result.source, encoding="utf-8")
            expected = subprocess.run(["lua", str(original)], capture_output=True, check=True)
            actual = subprocess.run(["lua", str(output)], capture_output=True)
            self.assertEqual(0, actual.returncode, actual.stderr)
            self.assertEqual(expected.stdout, actual.stdout)


if __name__ == "__main__":
    unittest.main()
