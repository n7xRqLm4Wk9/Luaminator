from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from lurith import CONFIGS, Obfuscator

CONSTRUCT_CASES = {
    "expressions": """--@lurith-vm
local function calculate(a, b)
    local value = -a + b * 2
    local text = "x" .. tostring(value)
    return (a < b and #text > 0) or value == 0
end
print(calculate(2, 4))
""",
    "control-flow": """--@lurith-vm
local function calculate(limit)
    local total, index = 0, 0
    while index < limit do index = index + 1; if index == 8 then break end; total = total + index end
    repeat total = total - 1 until total < 20
    if total < 5 then total = 5 elseif total > 30 then total = 30 else total = total + 1 end
    return total
end
print(calculate(10))
""",
    "loops": """--@lurith-vm
local function calculate(values)
    local total = 0
    for index = 1, 5 do total = total + index end
    for index, value in ipairs(values) do total = total + index + value end
    for key, value in next, {a = 2, b = 3}, nil do if key then total = total + value end end
    return total
end
print(calculate({4, 5}))
""",
    "tables": """--@lurith-vm
local function calculate(a, b)
    local key = "dynamic"
    local result = {a, b, named = a + b, [key] = 7}
    result.named = result.named + 1
    result[key] = result[key] + 2
    return result[1] + result[2] + result.named + result.dynamic
end
print(calculate(3, 4))
""",
    "closures-upvalues": """local counter = 1
--@lurith-vm
local function calculate(value)
    local function helper(input) return math.abs(input) + 1 end
    counter = counter + helper(value)
    return counter
end
print(calculate(-3), counter)
""",
    "returns-varargs": """--@lurith-no-vm
local function native(prefix, ...) return prefix, ... end
--@lurith-vm
local function fixed(value) return value, value + 1, value + 2 end
--@lurith-vm
local function forward(prefix, ...) return native(prefix, ...) end
local a, b, c = fixed(3)
local x, y, z = forward(6, 7, 8)
print(a, b, c, x, y, z)
""",
}


class ConstructMatrixTests(unittest.TestCase):
    def test_every_supported_construct_compiles_in_every_config(self) -> None:
        for case_name, source in CONSTRUCT_CASES.items():
            for config in CONFIGS:
                with self.subTest(case=case_name, config=config):
                    result = Obfuscator(config, "lua51", seed=123).obfuscate(source)
                    self.assertTrue(result.syntax_validated)
                    self.assertGreater(result.virtualized_functions, 0)
                    self.assertGreater(result.ir_instruction_count, 0)

    @unittest.skipUnless(shutil.which("lua"), "Lua interpreter is not installed")
    def test_every_supported_construct_matches_puc_lua(self) -> None:
        runtime = shutil.which("lua")
        assert runtime is not None
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for case_name, source in CONSTRUCT_CASES.items():
                original = root / f"{case_name}.lua"
                original.write_text(source, encoding="utf-8")
                expected = subprocess.run([runtime, str(original)], capture_output=True, check=True).stdout
                for config in CONFIGS:
                    result = Obfuscator(config, "lua51", seed=321).obfuscate(source)
                    output = root / f"{case_name}-{config}.lua"
                    output.write_text(result.source, encoding="utf-8")
                    completed = subprocess.run([runtime, str(output)], capture_output=True)
                    self.assertEqual(0, completed.returncode, completed.stderr.decode("utf-8", "replace"))
                    self.assertEqual(expected, completed.stdout)


if __name__ == "__main__":
    unittest.main()
