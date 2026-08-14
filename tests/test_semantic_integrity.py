from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from benchmarks.tamper_capture import SCENARIOS, capture_vm
from benchmarks.tamper_mutations import MUTATIONS
from lurith import Obfuscator

SEMANTIC_SOURCE = """--@lurith-vm
local function same(value)
    return value
end
local nan = 0 / 0
local object = {tag = "x"}
print(same(nan) ~= same(nan), same(object) == object, same(false) == false)
"""


class SemanticIntegrityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.captures = {
            scenario.config: capture_vm(scenario, "lua51")
            for scenario in (SCENARIOS[0], SCENARIOS[2], SCENARIOS[3], SCENARIOS[4])
        }
        cls.mutations = {spec.mutation_id: spec for spec in MUTATIONS}

    def test_semantic_invariants_are_enabled_only_for_integrity_profiles(self) -> None:
        expected = {
            "wrapper-handle": "function identity/handle presence",
            "instruction-pointer-start": "control-flow entry state",
            "vm-parameter-state": "parameter frame consistency",
            "vm-stack-transition": "constant-load stack transition",
        }
        for mutation_id, detector in expected.items():
            with self.subTest(mutation=mutation_id, config="low"):
                low = self.mutations[mutation_id].apply(self.captures["low"])
                assert low is not None
                self.assertIsNone(low.expected_detector)
            for config in ("medium", "high", "very-high"):
                with self.subTest(mutation=mutation_id, config=config):
                    application = self.mutations[mutation_id].apply(self.captures[config])
                    assert application is not None
                    self.assertEqual(detector, application.expected_detector)

    def test_parameter_consistency_has_nan_identity_and_boolean_safe_path(self) -> None:
        for config in ("medium", "high", "very-high"):
            with self.subTest(config=config):
                result = Obfuscator(config, "lua51", seed=5511).obfuscate(SEMANTIC_SOURCE)
                self.assertIn("~=", result.source)
                self.assertNotIn("@lurith-vm", result.source)

    @unittest.skipUnless(shutil.which("lua"), "Lua interpreter is not installed")
    def test_parameter_consistency_preserves_nan_table_and_boolean_arguments(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for config in ("medium", "high", "very-high"):
                with self.subTest(config=config):
                    result = Obfuscator(config, "lua51", seed=5511).obfuscate(SEMANTIC_SOURCE)
                    output = root / f"{config}.lua"
                    output.write_text(result.source, encoding="utf-8")
                    completed = subprocess.run(["lua", str(output)], capture_output=True, text=True)
                    self.assertEqual(0, completed.returncode, completed.stderr)
                    self.assertEqual("true\ttrue\ttrue\n", completed.stdout)


if __name__ == "__main__":
    unittest.main()
