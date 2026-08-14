from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from lurith import (
    CONFIGS,
    EngineLimits,
    FunctionVmError,
    Obfuscator,
    ResourceLimitError,
    SyntaxValidationError,
    __version__,
)

SAMPLE = """-- sample comment
local greeting = "hello world"
local repeated = "hello world"
local escaped = "line\\nnext"
print(greeting, repeated, escaped)
"""


class ObfuscatorTests(unittest.TestCase):
    def test_every_config(self) -> None:
        for name in CONFIGS:
            with self.subTest(config=name):
                result = Obfuscator(name, "lua51", seed=42).obfuscate(SAMPLE)
                self.assertIn("string.char", result.source)
                self.assertGreater(result.virtualized_literals, 0)
                self.assertNotIn('"hello world"', result.source)
                self.assertGreaterEqual(result.unique_literals, 2)
                if name != "low":
                    self.assertGreater(result.renamed_locals, 0)
                self.assertTrue(result.syntax_validated)

    def test_versioned_watermark_is_first_for_regular_source(self) -> None:
        result = Obfuscator("normal", seed=3).obfuscate('return "hello"')
        expected = f"-- [Obfuscated using Lurith {__version__}, yk you shouldn't be seeing this :) ]\n"
        self.assertTrue(result.source.startswith(expected))

    def test_watermark_preserves_required_luau_directive_position(self) -> None:
        result = Obfuscator("normal", "luau", seed=3).obfuscate('--!strict\nreturn "hello"')
        expected = f"--!strict\n-- [Obfuscated using Lurith {__version__}, yk you shouldn't be seeing this :) ]\n"
        self.assertTrue(result.source.startswith(expected))

    def test_reobfuscation_replaces_instead_of_stacking_watermarks(self) -> None:
        first = Obfuscator("normal", seed=3).obfuscate('return "hello"').source
        second = Obfuscator("normal", seed=4).obfuscate(first).source
        self.assertEqual(1, second.count("[Obfuscated using Lurith"))

    def test_rebrand_replaces_legacy_watermark(self) -> None:
        legacy = '-- [Obfuscated using Luaminator 4.2.2, yk you shouldn\'t be seeing this :) ]\nreturn "hello"'
        result = Obfuscator("normal", seed=4).obfuscate(legacy).source
        self.assertNotIn("Obfuscated using Luaminator", result)
        self.assertEqual(1, result.count("[Obfuscated using Lurith"))

    def test_deterministic_seed(self) -> None:
        first = Obfuscator("high", seed=99).obfuscate(SAMPLE).source
        second = Obfuscator("high", seed=99).obfuscate(SAMPLE).source
        self.assertEqual(first, second)

    def test_luau_directive_and_type_literal_stay_valid(self) -> None:
        source = (
            "--!strict\n"
            'type Mode = "fast" | "slow"\n'
            'type Multiline =\n    "left"\n    | "right"\n'
            'local mode: "fast" = "fast"\n'
            "print(mode)\n"
        )
        result = Obfuscator("high", "luau", seed=7).obfuscate(source)
        self.assertTrue(result.source.startswith("--!strict\n"))
        self.assertIn('type Mode="fast"|"slow"', result.source)
        self.assertIn('type Multiline=\n"left"\n|"right"', result.source)
        self.assertIn(':"fast"="fast"', result.source)
        self.assertGreater(result.renamed_locals, 0)

    def test_no_strings_needs_no_runtime(self) -> None:
        result = Obfuscator("normal", seed=5).obfuscate("local x = 1\nreturn x + 2\n")
        self.assertNotIn("string.char", result.source)

    def test_very_high_masks_integer_literals(self) -> None:
        source = "local t={" + ",".join(str(value) for value in range(1, 31)) + "}\nreturn t[3]\n"
        result = Obfuscator("very-high", seed=17).obfuscate(source)
        self.assertGreater(result.masked_integers, 20)
        self.assertIn(")-", result.source)

    def test_generated_expression_corpus_stays_syntax_valid(self) -> None:
        operators = ["+", "-", "*", "%", "^"]
        for seed in range(75):
            operator = operators[seed % len(operators)]
            source = f"local left={seed + 1}\nlocal right={seed + 2}\nreturn (left {operator} right)\n"
            result = Obfuscator("very-high", "lua51", seed=seed).obfuscate(source)
            self.assertTrue(result.syntax_validated)

    def test_scope_aware_renaming_preserves_globals_and_fields(self) -> None:
        source = """local outerSecret = 2
local function calculateValue(argumentValue)
    local innerSecret = argumentValue + outerSecret
    return {visibleField = innerSecret}
end
print(calculateValue(3).visibleField)
"""
        result = Obfuscator("high", "lua51", seed=81).obfuscate(source)
        self.assertNotIn("outerSecret", result.source)
        self.assertNotIn("calculateValue", result.source)
        self.assertNotIn("argumentValue", result.source)
        self.assertNotIn("innerSecret", result.source)
        self.assertIn("print", result.source)
        self.assertIn("visibleField", result.source)
        self.assertGreaterEqual(result.renamed_locals, 4)

    def test_utf8_before_local_keeps_scope_offsets_correct(self) -> None:
        source = 'local title="héllo"\nlocal secretValue=7\nreturn title,secretValue\n'
        result = Obfuscator("normal", "lua51", seed=44).obfuscate(source)
        self.assertNotIn("secretValue", result.source)
        self.assertNotIn("local title", result.source)

    def test_invalid_lua_is_rejected_before_transform(self) -> None:
        with self.assertRaises(SyntaxValidationError):
            Obfuscator("high", "lua51", seed=1).obfuscate("local value =\n")

    def test_invalid_luau_is_rejected_instead_of_using_fallback(self) -> None:
        with self.assertRaises(SyntaxValidationError):
            Obfuscator("very-high", "luau", seed=1).obfuscate("local value: number =\n")

    def test_resource_limits_reject_pathological_token_count(self) -> None:
        limits = EngineLimits(max_tokens=8)
        with self.assertRaises(ResourceLimitError):
            Obfuscator("high", "lua51", seed=1, limits=limits).obfuscate("local a=1\nlocal b=2\nreturn a+b")

    def test_high_level_fragments_long_literals(self) -> None:
        result = Obfuscator("very-high", "lua51", seed=2).obfuscate('return "abcdefghijklmnopqrstuvwxyz"')
        self.assertGreater(result.unique_literals, 1)
        self.assertIn("..", result.source)

    def test_annotated_expression_function_is_vm_compiled(self) -> None:
        source = """--@lurith-vm
local function calculate(a, b)
    return -(a * 3) + b
end
return calculate(4, 20)
"""
        result = Obfuscator("high", "lua51", seed=222).obfuscate(source)
        self.assertEqual(1, result.virtualized_functions)
        self.assertIsNotNone(result.vm_profile)
        self.assertNotIn("@lurith-vm", result.source)

    def test_annotation_text_inside_string_does_not_trigger_vm(self) -> None:
        source = """local marker = "--@lurith-vm"
local function calculate(a)
    return math.abs(a)
end
return calculate(-2), marker
"""
        result = Obfuscator("high", "lua51", seed=1).obfuscate(source)
        self.assertEqual(0, result.virtualized_functions)

    def test_annotated_function_supports_common_vararg_cases(self) -> None:
        source = """--@lurith-no-vm
local function native(prefix, ...) return prefix, ... end
--@lurith-vm
local function passthrough(...) return ... end
--@lurith-vm
local function forward(prefix, ...)
    local count = select("#", ...)
    if count > 0 then return native(prefix, ...) end
    return prefix
end
local a, b, c = passthrough(1, 2, 3)
local x, y, z = forward(4, 5, 6)
return a + b + c + x + y + z
"""
        result = Obfuscator("high", "lua51", seed=1).obfuscate(source)
        self.assertEqual(2, result.virtualized_functions)

    def test_annotated_typed_luau_function_is_vm_compiled(self) -> None:
        source = """--!strict
--@lurith-vm
local function calculate(a: number, b: number): number
    return a * 2 + b
end
return calculate(4, 5)
"""
        result = Obfuscator("high", "luau", seed=90).obfuscate(source)
        self.assertEqual(1, result.virtualized_functions)
        self.assertTrue(result.syntax_validated)
        self.assertTrue(result.source.startswith("--!strict\n"))

    def test_annotated_function_supports_short_circuit_logic(self) -> None:
        source = """--@lurith-vm
local function choose(condition, yesValue, noValue)
    return (condition and yesValue) or noValue
end
return choose(false, "yes", "no")
"""
        result = Obfuscator("very-high", "lua51", seed=33).obfuscate(source)
        self.assertEqual(1, result.virtualized_functions)
        self.assertTrue(result.syntax_validated)

    def test_statement_vm_supports_locals_branches_and_loops(self) -> None:
        source = """--@lurith-vm
local function calculate(limit)
    local total = 0
    local index = 0
    while index < limit do
        index = index + 1
        if index % 2 == 0 then
            total = total + index
        end
    end
    repeat total = total - 1 until total < 20
    for step = 1, 3 do total = total + step end
    return total
end
return calculate(10)
"""
        result = Obfuscator("high", "lua51", seed=101).obfuscate(source)
        self.assertEqual(1, result.virtualized_functions)
        self.assertTrue(result.syntax_validated)
        self.assertGreater(result.renamed_locals, 10)

    def test_statement_vm_supports_single_upvalue_writes(self) -> None:
        source = """local counter = 1
--@lurith-vm
local function increment(amount)
    counter = counter + amount
    return counter
end
local first = increment(2)
local second = increment(3)
return first + second + counter
"""
        result = Obfuscator("very-high", "lua51", seed=707).obfuscate(source)
        self.assertEqual(1, result.virtualized_functions)
        self.assertTrue(result.syntax_validated)

    def test_statement_vm_supports_non_capturing_nested_closure(self) -> None:
        source = """--@lurith-vm
local function calculate(value)
    local function helper(input)
        local absolute = math.abs(input)
        return absolute + 1
    end
    return helper(value)
end
return calculate(-4)
"""
        result = Obfuscator("very-high", "lua51", seed=606).obfuscate(source)
        self.assertEqual(1, result.virtualized_functions)
        self.assertTrue(result.syntax_validated)

    def test_statement_vm_rejects_nested_closure_that_captures_vm_local(self) -> None:
        source = """--@lurith-vm
local function calculate(value)
    local function helper()
        return value + 1
    end
    return helper()
end
"""
        with self.assertRaises(FunctionVmError):
            Obfuscator("very-high", "lua51", seed=606).obfuscate(source)

    def test_statement_vm_supports_safe_generic_for(self) -> None:
        source = """--@lurith-vm
local function total(values)
    local result = 0
    for index, value in ipairs(values) do
        result = result + index + value
    end
    for key, value in pairs({a = 2, b = 3}) do
        if key ~= "missing" then result = result + value end
    end
    return result
end
return total({4, 5, 6})
"""
        result = Obfuscator("very-high", "lua51", seed=505).obfuscate(source)
        self.assertEqual(1, result.virtualized_functions)
        self.assertTrue(result.syntax_validated)

    def test_statement_vm_supports_fixed_and_tail_multiple_returns(self) -> None:
        source = """--@lurith-no-vm
local function nativeValues(value) return value, value + 1, value + 2 end
--@lurith-vm
local function fixed(value)
    return value, value + 1, value + 2
end
--@lurith-vm
local function tail(value)
    return nativeValues(value)
end
local a, b, c = fixed(4)
local x, y, z = tail(7)
return a + b + c + x + y + z
"""
        result = Obfuscator("very-high", "lua51", seed=404).obfuscate(source)
        self.assertEqual(2, result.virtualized_functions)
        self.assertTrue(result.syntax_validated)

    def test_statement_vm_supports_table_constructors_and_single_writes(self) -> None:
        source = """--@lurith-vm
local function build(first, second)
    local key = "dynamic"
    local result = {first, second, named = first + second, [key] = 7}
    result.named = result.named + 1
    result[key] = result[key] + 2
    return result[1] + result[2] + result.named + result.dynamic
end
return build(3, 4)
"""
        result = Obfuscator("very-high", "lua51", seed=303).obfuscate(source)
        self.assertEqual(1, result.virtualized_functions)
        self.assertTrue(result.syntax_validated)

    def test_statement_vm_supports_calls_methods_and_table_reads(self) -> None:
        source = """local object = {value = 4}
function object:add(amount) return self.value + amount end
--@lurith-vm
local function calculate(target, amount)
    local base = target.value + amount
    local absolute = math.abs(-base)
    print(absolute)
    return absolute + target:add(3)
end
return calculate(object, 2)
"""
        result = Obfuscator("high", "lua51", seed=202).obfuscate(source)
        self.assertEqual(1, result.virtualized_functions)
        self.assertTrue(result.syntax_validated)

    def test_configured_anti_tamper_modes_are_reported(self) -> None:
        source = "--@lurith-vm\nlocal function value(a) return a + 1 end\nreturn value(2)"
        expected = {"low": "off", "normal": "off", "medium": "once", "high": "sampled", "very-high": "always"}
        for config, mode in expected.items():
            with self.subTest(config=config):
                result = Obfuscator(config, "lua51", seed=5).obfuscate(source)
                self.assertEqual(mode, result.anti_tamper_mode)

    def test_safe_functions_are_automatically_virtualized_at_high_levels(self) -> None:
        source = """local function calculate(a, b)
    local total = a + b
    local index = 0
    while index < 5 do
        index = index + 1
        total = total + index
    end
    if total > 20 then total = 20 end
    return total
end
return calculate(2, 3)
"""
        normal = Obfuscator("normal", "lua51", seed=12).obfuscate(source)
        high = Obfuscator("high", "lua51", seed=12).obfuscate(source)
        self.assertEqual(0, normal.automatically_virtualized_functions)
        self.assertEqual(1, high.automatically_virtualized_functions)
        self.assertEqual(1, high.virtualized_functions)

    def test_automatic_selection_skips_unsupported_function_without_error(self) -> None:
        source = """local function swap(values)
    local first = values[1]
    local second = values[2]
    values[1], values[2] = second, first
    if values[1] then first = first + 1 end
    return values[1] + values[2] + first
end
return swap({1, 2})
"""
        result = Obfuscator("very-high", "lua51", seed=7).obfuscate(source)
        self.assertEqual(0, result.automatically_virtualized_functions)
        self.assertEqual(0, result.virtualized_functions)

    def test_no_vm_annotation_overrides_automatic_selection(self) -> None:
        source = """--@lurith-no-vm
local function calculate(a)
    local total = 0
    for index = 1, 10 do total = total + index + a end
    return total
end
return calculate(2)
"""
        result = Obfuscator("very-high", "lua51", seed=9).obfuscate(source)
        self.assertEqual(0, result.virtualized_functions)

    def test_hot_annotation_excludes_function_from_automatic_vm(self) -> None:
        source = """--@lurith-hot
local function perFrame(a)
    local total = 0
    for index = 1, 100 do total = total + index + a end
    return total
end
return perFrame(2)
"""
        result = Obfuscator("very-high", "lua51", seed=9).obfuscate(source)
        self.assertEqual(0, result.virtualized_functions)

    def test_statement_vm_rejects_unsafe_semantics(self) -> None:
        generic = """--@lurith-vm
local function total(values)
    local result = 0
    for a, b, c, d, e in values do result = result + 1 end
    return result
end
"""
        with self.assertRaises(FunctionVmError):
            Obfuscator("high", "lua51", seed=1).obfuscate(generic)

        mixed_table_write = """--@lurith-vm
local function update(target)
    target.first, target.second = 1, 2
    return target.first
end
"""
        with self.assertRaises(FunctionVmError):
            Obfuscator("high", "lua51", seed=1).obfuscate(mixed_table_write)

    @unittest.skipUnless(shutil.which("lua"), "Lua interpreter is not installed")
    def test_lua_runtime_behavior(self) -> None:
        original = 'local s="aaaa hello\\nworld"\nprint(s)\n'
        obfuscated = Obfuscator("very-high", "lua51", seed=1234).obfuscate(original).source
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "test.lua")
            path.write_text(obfuscated, encoding="utf-8")
            completed = subprocess.run(["lua", str(path)], capture_output=True, text=True, check=True)
        self.assertEqual("aaaa hello\nworld\n", completed.stdout)


if __name__ == "__main__":
    unittest.main()
