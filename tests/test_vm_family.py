from __future__ import annotations

import random
import unittest

from lurith import Obfuscator, VmFamilyError
from lurith.vm_profile import create_vm_profile

SOURCE = """--@lurith-vm
local function calculate(value)
    local total = value + 1
    return total
end
print(calculate(2))
"""


class VmFamilyTests(unittest.TestCase):
    def test_named_families_select_existing_structures(self) -> None:
        classic = create_vm_profile(random.Random(4), 3, "classic")
        balanced = create_vm_profile(random.Random(4), 3, "balanced")
        packed = create_vm_profile(random.Random(4), 3, "packed")
        staged = create_vm_profile(random.Random(4), 3, "staged")
        self.assertEqual(
            ("linear", False, "rolling"), (classic.dispatcher, classic.packed_bytecode, classic.integrity_family)
        )
        self.assertEqual(
            ("binary", False, "fletcher"), (balanced.dispatcher, balanced.packed_bytecode, balanced.integrity_family)
        )
        self.assertEqual(
            ("bucket", True, "fletcher"), (packed.dispatcher, packed.packed_bytecode, packed.integrity_family)
        )
        self.assertEqual(
            ("bucket", False, "fletcher", "staged"),
            (staged.dispatcher, staged.packed_bytecode, staged.integrity_family, staged.execution_style),
        )

    def test_invalid_family_config_combinations_are_rejected(self) -> None:
        with self.assertRaisesRegex(VmFamilyError, "normal or higher"):
            Obfuscator("low", vm_family="balanced")
        with self.assertRaisesRegex(VmFamilyError, "high or very-high"):
            Obfuscator("medium", vm_family="packed")

    def test_result_reports_selected_family_and_profile(self) -> None:
        for family, marker in (
            ("classic", "linear"),
            ("balanced", "binary"),
            ("packed", "bucket"),
            ("staged", "bucket"),
        ):
            with self.subTest(family=family):
                result = Obfuscator("high", "lua51", seed=5, vm_family=family).obfuscate(SOURCE)
                self.assertEqual(family, result.vm_family)
                self.assertIsNotNone(result.vm_profile)
                execution = "staged" if family == "staged" else "inline"
                self.assertIn(f"family:{family}/execution:{execution}/{marker}/", result.vm_profile or "")

    def test_source_directive_selects_family_and_is_removed(self) -> None:
        result = Obfuscator("high", "lua51", seed=5).obfuscate("--@lurith-vm-family packed\n" + SOURCE)
        self.assertEqual("packed", result.vm_family)
        self.assertNotIn("@lurith-vm-family", result.source)

    def test_legacy_family_directive_remains_an_input_alias(self) -> None:
        result = Obfuscator("high", "lua51", seed=5).obfuscate("--@luaminator-vm-family packed\n" + SOURCE)
        self.assertEqual("packed", result.vm_family)
        self.assertNotIn("@luaminator-vm-family", result.source)

    def test_source_and_caller_conflict_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "caller selected"):
            Obfuscator("high", "lua51", seed=5, vm_family="classic").obfuscate(
                "--@lurith-vm-profile packed\n" + SOURCE
            )

    def test_directive_must_be_unique_and_before_code(self) -> None:
        with self.assertRaisesRegex(ValueError, "at most one"):
            Obfuscator("high", "lua51", seed=5).obfuscate(
                "--@lurith-vm-family classic\n--@lurith-vm-family balanced\n" + SOURCE
            )
        with self.assertRaisesRegex(ValueError, "before source code"):
            Obfuscator("high", "lua51", seed=5).obfuscate("local first=1\n--@lurith-vm-family classic\n" + SOURCE)

    def test_directive_text_inside_string_is_ignored(self) -> None:
        result = Obfuscator("high", "lua51", seed=5).obfuscate(
            'local text="--@lurith-vm-family packed"\nprint(text)'
        )
        self.assertEqual("auto", result.vm_family)


if __name__ == "__main__":
    unittest.main()
