from __future__ import annotations

import random
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from lurith import Obfuscator
from lurith.native_flow import obfuscate_native_control_flow
from lurith.syntax import require_valid_syntax

SOURCE = """local value = 0
value = value + 1
print(value)
"""


class NativeFlowTests(unittest.TestCase):
    def test_opaque_wrapper_does_not_wrap_local_declaration(self) -> None:
        tree = require_valid_syntax(SOURCE, "lua51")
        result = obfuscate_native_control_flow(
            SOURCE,
            tree,
            random.Random(1),
            opaque_probability=1.0,
            flatten_probability=0.0,
        )
        self.assertEqual(2, result.opaque_predicates)
        self.assertEqual(0, result.flattened_statements)
        self.assertIn("local value = 0", result.source)
        self.assertGreaterEqual(result.source.count("if "), 2)

    def test_flatten_wrapper_uses_bounded_state_loop(self) -> None:
        tree = require_valid_syntax(SOURCE, "lua51")
        result = obfuscate_native_control_flow(
            SOURCE,
            tree,
            random.Random(2),
            opaque_probability=0.0,
            flatten_probability=1.0,
        )
        self.assertEqual(0, result.opaque_predicates)
        self.assertEqual(2, result.flattened_statements)
        self.assertIn("repeat", result.source)
        self.assertIn("until", result.source)

    def test_protected_prefix_is_not_transformed(self) -> None:
        source = "first = 1\nsecond = 2\n"
        tree = require_valid_syntax(source, "lua51")
        prefix = len(b"first = 1\n")
        result = obfuscate_native_control_flow(
            source,
            tree,
            random.Random(3),
            protected_prefix_bytes=prefix,
            opaque_probability=1.0,
        )
        self.assertEqual(1, result.opaque_predicates)
        self.assertIn("first = 1", result.source)

    def test_nested_callback_calls_never_create_overlapping_replacements(self) -> None:
        source = """local function schedule()
    task.spawn(function()
        print("callback")
    end)
end
schedule()
"""
        tree = require_valid_syntax(source, "lua51")
        result = obfuscate_native_control_flow(
            source,
            tree,
            random.Random(9),
            opaque_probability=0.0,
            flatten_probability=1.0,
        )
        self.assertEqual(2, result.flattened_statements)
        require_valid_syntax(result.source, "lua51")

    def test_low_is_disabled_and_very_high_reports_metrics(self) -> None:
        source = """--@lurith-no-vm
local function calculate(value)
    value = value + 1
    print(value)
    value = value * 2
    print(value)
    return value
end
return calculate(3)
"""
        low = Obfuscator("low", "lua51", seed=1).obfuscate(source)
        self.assertEqual(0, low.opaque_predicates + low.flattened_native_statements)
        transformed = [Obfuscator("very-high", "lua51", seed=seed).obfuscate(source) for seed in range(10)]
        transformed_counts = [result.opaque_predicates + result.flattened_native_statements for result in transformed]
        self.assertTrue(any(count > 0 for count in transformed_counts))

    @unittest.skipUnless(shutil.which("lua"), "Lua interpreter is not installed")
    def test_native_flow_matches_puc_lua(self) -> None:
        runtime = shutil.which("lua")
        assert runtime is not None
        source = """local value = 1
for index = 1, 5 do value = value + index; print(value) end
print(value)
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = root / "original.lua"
            original.write_text(source, encoding="utf-8")
            expected = subprocess.run([runtime, str(original)], capture_output=True, check=True).stdout
            for seed in range(20):
                result = Obfuscator("very-high", "lua51", seed=seed).obfuscate(source)
                output = root / f"output-{seed}.lua"
                output.write_text(result.source, encoding="utf-8")
                completed = subprocess.run([runtime, str(output)], capture_output=True)
                self.assertEqual(0, completed.returncode, completed.stderr.decode("utf-8", "replace"))
                self.assertEqual(expected, completed.stdout)


if __name__ == "__main__":
    unittest.main()
