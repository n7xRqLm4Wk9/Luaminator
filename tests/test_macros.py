from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from lurith import MacroError, Obfuscator

MACRO_SOURCE = """if not LPH_OBFUSCATED then
    LPH_JIT = function(...) return ... end
    LPH_JIT_MAX = function(...) return ... end
    LPH_NO_VIRTUALIZE = function(...) return ... end
end

local fast = LPH_JIT(function(value)
    return value + 1
end)
local faster = LPH_JIT_MAX(function(value)
    return value * 2
end)
local native = LPH_NO_VIRTUALIZE(function(value)
    return value - 3
end)
print(fast(4), faster(5), native(9), LPH_OBFUSCATED, LPH_LINE)
"""


class MacroTests(unittest.TestCase):
    def test_luraph_style_subset_expands_and_removes_reserved_names(self) -> None:
        result = Obfuscator("high", "lua51", seed=17).obfuscate(MACRO_SOURCE)
        self.assertEqual(6, result.expanded_macros)
        self.assertEqual(
            ("LPH_JIT", "LPH_JIT_MAX", "LPH_LINE", "LPH_NO_VIRTUALIZE", "LPH_OBFUSCATED"),
            result.macro_names,
        )
        self.assertNotIn("LPH_", result.source)
        self.assertIn("expand-macros", result.pipeline)

    def test_obfuscated_branch_folding_preserves_branch_scope(self) -> None:
        source = """local value = "outer"
if LPH_OBFUSCATED then
    local value = "inner"
    print(value)
else
    print("wrong")
end
print(value)
"""
        result = Obfuscator("low", "lua51", seed=1).obfuscate(source)
        self.assertEqual(1, result.expanded_macros)
        self.assertNotIn("wrong", result.source)

    def test_line_macro_uses_original_source_line_before_branch_folding(self) -> None:
        source = """if not LPH_OBFUSCATED then
    LPH_JIT = function(...) return ... end
end
print(LPH_LINE)
"""
        result = Obfuscator("low", "lua51", seed=1).obfuscate(source)
        self.assertIn("print(4)", result.source)

    def test_macro_names_inside_strings_and_comments_are_ignored(self) -> None:
        source = """-- LPH_ENCFUNC is documentation here
local value = "LPH_CRASH LPH_UNKNOWN"
print(value)
"""
        result = Obfuscator("normal", "lua51", seed=1).obfuscate(source)
        self.assertEqual(0, result.expanded_macros)

    def test_unsupported_and_malformed_macros_fail_clearly(self) -> None:
        with self.assertRaisesRegex(MacroError, "Unsupported.*LPH_ENCFUNC"):
            Obfuscator("high", "lua51", seed=1).obfuscate('local f=LPH_ENCFUNC(function() end,"key",runtimeKey)')
        with self.assertRaisesRegex(MacroError, "exactly one anonymous function"):
            Obfuscator("high", "lua51", seed=1).obfuscate("local f=LPH_JIT(existingFunction)")
        with self.assertRaisesRegex(MacroError, "read-only"):
            Obfuscator("high", "lua51", seed=1).obfuscate("LPH_LINE=4")
        with self.assertRaisesRegex(MacroError, "cannot be called"):
            Obfuscator("high", "lua51", seed=1).obfuscate("return LPH_OBFUSCATED()")

    def test_luau_typed_anonymous_macro_function_stays_valid(self) -> None:
        source = """--!strict
local fast = LPH_JIT(function(value: number): number
    return value + 1
end)
print(fast(4))
"""
        result = Obfuscator("high", "luau", seed=4).obfuscate(source)
        self.assertTrue(result.source.startswith("--!strict\n"))
        self.assertNotIn("LPH_JIT", result.source)

    @unittest.skipUnless(shutil.which("lua"), "Lua interpreter is not installed")
    def test_expanded_macro_runtime_semantics(self) -> None:
        result = Obfuscator("high", "lua51", seed=17).obfuscate(MACRO_SOURCE)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "macro.lua"
            output.write_text(result.source, encoding="utf-8")
            completed = subprocess.run(["lua", str(output)], capture_output=True, text=True)
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertEqual("5\t10\t6\ttrue\t16\n", completed.stdout)


if __name__ == "__main__":
    unittest.main()
