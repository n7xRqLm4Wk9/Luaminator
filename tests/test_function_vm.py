from __future__ import annotations

import random
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from lurith import Obfuscator
from lurith.function_vm import FunctionVmError, virtualize_annotated_functions
from lurith.syntax import require_valid_syntax


class StatementVmTests(unittest.TestCase):
    def test_legacy_annotation_remains_an_input_alias(self) -> None:
        source = "--@luaminator-vm\nlocal function value(a) return a + 1 end\nreturn value(2)\n"
        tree = require_valid_syntax(source, "lua51")
        result = virtualize_annotated_functions(source, tree, random.Random(10))
        self.assertEqual(1, result.virtualized_functions)
        self.assertNotIn("@luaminator-vm", result.source)

    def test_two_functions_share_one_dispatcher(self) -> None:
        source = """--@lurith-vm
local function first(value) local result = value + 1; return result end
--@lurith-vm
local function second(value) local result = value * 2; return result end
return first(2), second(3)
"""
        tree = require_valid_syntax(source, "lua51")
        result = virtualize_annotated_functions(source, tree, random.Random(10))
        self.assertEqual(2, result.virtualized_functions)
        self.assertEqual(1, result.source.count("while true do"))

    def test_tail_call_is_lowered_without_collapsing_returns(self) -> None:
        source = """local function helper() return 1, 2 end
--@lurith-vm
local function wrapper()
    return helper()
end
"""
        tree = require_valid_syntax(source, "lua51")
        result = virtualize_annotated_functions(source, tree, random.Random(10))
        self.assertEqual(1, result.virtualized_functions)
        self.assertNotIn("@lurith-vm", result.source)

    def test_multi_return_argument_expansion_is_rejected(self) -> None:
        source = """local function values() return 1, 2 end
local function consume(...) return ... end
--@lurith-vm
local function wrapper()
    local result = consume(values())
    return result
end
"""
        tree = require_valid_syntax(source, "lua51")
        with self.assertRaises(FunctionVmError):
            virtualize_annotated_functions(source, tree, random.Random(10))

    @unittest.skipUnless(shutil.which("lua"), "Lua interpreter is not installed")
    def test_four_value_lists_preserve_every_middle_value(self) -> None:
        source = """local counter = 0
local function c() counter = counter + 1; return counter end
--@lurith-vm
local function check(...)
    print("call", c(), c(), c(), c())
    local values = {c(), c(), c(), c()}
    print("table", values[1], values[2], values[3], values[4], #values)
    local first, second, third, fourth = c(), c(), c(), c()
    print("assign", first, second, third, fourth)
    print("vararg", select("#", ...), ...)
    return c(), c(), c(), c()
end
print("return", check(21, nil, 23, 24))
"""
        result = Obfuscator("very-high", "lua51", seed=17, vm_family="auto").obfuscate(source)
        self.assertGreaterEqual(result.virtualized_functions, 1)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "four-values.lua")
            path.write_text(result.source, encoding="utf-8")
            completed = subprocess.run(["lua", str(path)], capture_output=True, text=True)
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertEqual(
            "call\t1\t2\t3\t4\n"
            "table\t5\t6\t7\t8\t4\n"
            "assign\t9\t10\t11\t12\n"
            "vararg\t4\t21\tnil\t23\t24\n"
            "return\t13\t14\t15\t16\n",
            completed.stdout,
        )

    @unittest.skipUnless(shutil.which("lua"), "Lua interpreter is not installed")
    def test_two_value_lists_remain_unchanged(self) -> None:
        source = """local counter = 0
local function c() counter = counter + 1; return counter end
--@lurith-vm
local function check(...)
    print("call", c(), c())
    local values = {c(), c()}
    print("table", values[1], values[2], #values)
    local first, second = c(), c()
    print("assign", first, second)
    print("vararg", select("#", ...), ...)
end
check(31, 32)
"""
        result = Obfuscator("very-high", "lua51", seed=23, vm_family="auto").obfuscate(source)
        self.assertGreaterEqual(result.virtualized_functions, 1)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "two-values.lua")
            path.write_text(result.source, encoding="utf-8")
            completed = subprocess.run(["lua", str(path)], capture_output=True, text=True)
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertEqual(
            "call\t1\t2\n"
            "table\t3\t4\t2\n"
            "assign\t5\t6\n"
            "vararg\t2\t31\t32\n",
            completed.stdout,
        )

    def test_integrity_modes_change_generated_runtime(self) -> None:
        source = '--@lurith-vm\nlocal function value(a) return a + "x" end\nprint(value("a"))'
        tree = require_valid_syntax(source, "lua51")
        disabled = virtualize_annotated_functions(source, tree, random.Random(4), anti_tamper_mode="off")
        enabled = virtualize_annotated_functions(source, tree, random.Random(4), anti_tamper_mode="once")
        self.assertNotEqual(disabled.source, enabled.source)
        self.assertNotIn("Lurith VM integrity check failed", enabled.source)
        self.assertGreater(enabled.source.count("string.byte"), disabled.source.count("string.byte"))

    def test_high_profile_removes_known_runtime_error_fingerprints(self) -> None:
        source = """--@lurith-vm
local function value(a)
    local total = 0
    for index = 1, a do total = total + index end
    return total
end
print(value(4))
"""
        tree = require_valid_syntax(source, "lua51")
        profiles = set()
        for seed in range(20):
            result = virtualize_annotated_functions(
                source,
                tree,
                random.Random(seed),
                anti_tamper_mode="always",
                polymorphism_level=4,
            )
            profiles.add(result.profile)
            self.assertNotIn("invalid function bytecode", result.source)
            self.assertNotIn("too many VM call arguments", result.source)
            self.assertNotIn("Lurith VM integrity check failed", result.source)
            self.assertNotIn("'for' step is zero", result.source)
            self.assertNotIn("@lurith-vm", result.source)
        self.assertGreater(len(profiles), 10)

    @unittest.skipUnless(shutil.which("lua"), "Lua interpreter is not installed")
    def test_tampered_program_trips_integrity_check(self) -> None:
        source = "--@lurith-vm\nlocal function value(a) return a + 1 end\nprint(value(2))"
        tree = require_valid_syntax(source, "lua51")
        result = virtualize_annotated_functions(source, tree, random.Random(4), anti_tamper_mode="always")
        tampered = re.sub(
            r"(\{\{-?\d+,\{\{)(\d+)",
            lambda match: match.group(1) + str(int(match.group(2)) + 1),
            result.source,
            count=1,
        )
        self.assertNotEqual(result.source, tampered)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "tampered.lua")
            path.write_text(tampered, encoding="utf-8")
            completed = subprocess.run(["lua", str(path)], capture_output=True, text=True)
        self.assertNotEqual(0, completed.returncode)
        self.assertTrue(completed.stderr.strip())
        self.assertNotIn("Lurith", completed.stderr)

    @unittest.skipUnless(shutil.which("lua"), "Lua interpreter is not installed")
    def test_tampered_wrapper_guard_trips_integrity_check(self) -> None:
        source = "--@lurith-vm\nlocal function value(a) return a + 1 end\nprint(value(2))"
        tree = require_valid_syntax(source, "lua51")
        result = virtualize_annotated_functions(source, tree, random.Random(4), anti_tamper_mode="always")
        tampered = re.sub(
            r"(return\s+\w+\(-?\d+,)(\d+)",
            lambda match: match.group(1) + str(int(match.group(2)) + 1),
            result.source,
            count=1,
        )
        self.assertNotEqual(result.source, tampered)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "tampered-guard.lua")
            path.write_text(tampered, encoding="utf-8")
            completed = subprocess.run(["lua", str(path)], capture_output=True, text=True)
        self.assertNotEqual(0, completed.returncode)
        self.assertTrue(completed.stderr.strip())


if __name__ == "__main__":
    unittest.main()
