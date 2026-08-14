from __future__ import annotations

import unittest

from lurith import Obfuscator
from lurith.config import get_config
from lurith.pipeline import build_pipeline


class PipelineTests(unittest.TestCase):
    def test_stage_order_is_explicit_and_stable(self) -> None:
        plan = build_pipeline(get_config("very-high"))
        self.assertEqual(
            (
                "parse",
                "validate-input",
                "normalize-watermark",
                "expand-macros",
                "lower-function-vm",
                "optimize-ir",
                "validate-ir",
                "encode-bytecode",
                "validate-bytecode",
                "obfuscate-native-flow",
                "validate-native-flow",
                "rename-locals",
                "protect-literals",
                "mask-integers",
                "strip-comments",
                "minify",
                "emit",
                "validate-output",
            ),
            plan.active_names,
        )

    def test_config_options_are_exposed_per_pass(self) -> None:
        medium = build_pipeline(get_config("medium"))
        vm_stage = medium.stage("lower-function-vm")
        self.assertEqual(24, vm_stage.option("auto-min-score"))
        self.assertEqual(55, vm_stage.option("auto-max-overhead"))
        self.assertEqual(2, vm_stage.option("polymorphism"))
        self.assertEqual("once", vm_stage.option("integrity"))
        self.assertEqual(1, medium.stage("optimize-ir").option("superinstruction-level"))
        native_stage = medium.stage("obfuscate-native-flow")
        self.assertEqual(0.08, native_stage.option("opaque-probability"))
        self.assertEqual(0.0, native_stage.option("flatten-probability"))
        low = build_pipeline(get_config("low"))
        self.assertFalse(low.enabled("rename-locals"))
        self.assertFalse(low.enabled("mask-integers"))

    def test_result_reports_active_pipeline_and_vm_metrics(self) -> None:
        source = """--@lurith-vm
local function calculate(value)
    local total = value + 1
    return total
end
return calculate(2)
"""
        result = Obfuscator("high", "lua51", seed=9).obfuscate(source)
        self.assertIn("validate-ir", result.pipeline)
        self.assertIn("validate-bytecode", result.pipeline)
        self.assertGreater(result.ir_instruction_count, 0)
        self.assertGreater(result.bytecode_word_count, result.ir_instruction_count)
        self.assertGreater(result.fused_instruction_count, 0)


if __name__ == "__main__":
    unittest.main()
