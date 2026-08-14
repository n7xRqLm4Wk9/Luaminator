from __future__ import annotations

import argparse
import shutil
import subprocess
import tempfile
from pathlib import Path

from lurith import CONFIGS, Obfuscator

LUA51_CASES = {
    "branches-and-loops": """--@lurith-vm
local function calculate(a, b)
    local x, y = a + 1, b * 2
    if x > y then x = x - 1 elseif x == y then x = 0 else x = x + y end
    while x < 20 do x = x + 2; if x == 10 then break end end
    repeat y = y - 1 until y <= 0
    return x + y
end
print(calculate(2, 3), calculate(5, 3), calculate(10, 2))
""",
    "numeric-for": """--@lurith-vm
local function calculate(limit)
    local total = 0
    for index = 1, limit, 2 do total = total + index end
    for index = limit, 1, -2 do total = total + index end
    return total
end
print(calculate(7), calculate(8))
""",
    "calls-and-methods": """local object = {value = 4}
function object:add(amount) return self.value + amount end
--@lurith-vm
local function calculate(target, amount)
    local base = target.value + amount
    local absolute = math.abs(-base)
    return absolute + target:add(3)
end
print(calculate(object, 2))
""",
    "shared-runtime": """local factor = 3
--@lurith-vm
local function first(value) local result = value * factor; return result + 1 end
--@lurith-vm
local function second(value) local result = first(value); return result * 2 end
print(first(4), second(5))
""",
    "tables-generic-upvalue": """local counter = 0
--@lurith-vm
local function calculate(first, second)
    local values = {first, second, named = first + second}
    values.named = values.named + 1
    for index, value in ipairs(values) do counter = counter + index + value end
    return counter, values.named
end
print(calculate(3, 4))
""",
    "nested-and-multiple-return": """--@lurith-vm
local function calculate(value)
    local function helper(input) return math.abs(input) + 1 end
    return helper(value), value + 2
end
print(calculate(-4))
""",
    "vararg-forwarding": """--@lurith-no-vm
local function native(prefix, ...) return prefix, ... end
--@lurith-vm
local function forward(prefix, ...) return native(prefix, ...) end
print(forward(1, 2, 3))
""",
}

LUAU_CASES = {
    "typed-continue": """--!strict
--@lurith-vm
local function calculate(limit: number): number
    local total, index = 0, 0
    while index < limit do
        index += 1
        if index % 2 == 0 then continue end
        total += index
    end
    return total
end
print(calculate(10))
""",
    "typed-numeric-for": """--!strict
--@lurith-vm
local function calculate(limit: number): number
    local total = 0
    for index = 1, limit do
        if index % 3 == 0 then total += index else total -= 1 end
    end
    return total
end
print(calculate(20))
""",
    "typed-tables-generic": """--!strict
local counter = 0
--@lurith-vm
local function calculate(values: {number}): number
    local result = {named = 1}
    for index, value in ipairs(values) do counter += index + value end
    result.named = result.named + counter
    return result.named
end
print(calculate({3, 4, 5}))
""",
    "typed-varargs": """--!nonstrict
--@lurith-no-vm
local function native(prefix, ...) return prefix, ... end
--@lurith-vm
local function forward(prefix, ...) return native(prefix, ...) end
print(forward(1, 2, 3))
""",
}


def run_case(runtime: str, source: str, dialect: str, directory: Path, name: str) -> int:
    extension = ".luau" if dialect == "luau" else ".lua"
    original = directory / f"{name}{extension}"
    original.write_text(source, encoding="utf-8")
    expected = subprocess.run([runtime, str(original)], capture_output=True, check=True).stdout
    checks = 0
    for index, config in enumerate(CONFIGS):
        result = Obfuscator(config, dialect, seed=50_000 + index).obfuscate(source)
        output = directory / f"{name}-{config}{extension}"
        output.write_text(result.source, encoding="utf-8")
        completed = subprocess.run([runtime, str(output)], capture_output=True)
        if completed.returncode != 0 or completed.stdout != expected:
            raise RuntimeError(
                f"Differential failure: {dialect}/{name}/{config}\n"
                f"expected stdout={expected!r}\nactual stdout={completed.stdout!r}\nstderr={completed.stderr!r}"
            )
        checks += 1
    return checks


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare original and Lurith output on real Lua runtimes.")
    parser.add_argument("--lua51", default=shutil.which("lua"), help="Path to a PUC Lua 5.1 executable")
    parser.add_argument("--luau", default=shutil.which("luau"), help="Path to the official Luau CLI")
    args = parser.parse_args()
    if not args.lua51 and not args.luau:
        parser.error("provide --lua51 and/or --luau")

    total = 0
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        if args.lua51:
            for name, source in LUA51_CASES.items():
                total += run_case(args.lua51, source, "lua51", directory, name)
        if args.luau:
            for name, source in LUAU_CASES.items():
                total += run_case(args.luau, source, "luau", directory, name)
    print(f"Differential runtime checks passed: {total}/{total}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
