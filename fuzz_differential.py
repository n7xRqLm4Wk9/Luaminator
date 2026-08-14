from __future__ import annotations

import argparse
import random
import shutil
import subprocess
import tempfile
from pathlib import Path

from lurith import CONFIGS, Obfuscator


def generate_program(rng: random.Random, index: int) -> str:
    kind = index % 5
    first = rng.randint(1, 20)
    second = rng.randint(1, 20)
    limit = rng.randint(2, 9)
    if kind == 0:
        return f"""--@lurith-vm
local function calculate(a)
    local value = a + {first}
    for index = 1, {limit} do
        if index % 2 == 0 then value = value + index else value = value - 1 end
    end
    while value < {first + second + 20} do value = value + {max(1, second // 3)} end
    return value
end
print(calculate({second}))
"""
    if kind == 1:
        return f"""--@lurith-vm
local function calculate(a, b)
    local key = "k{index}"
    local values = {{a, b, named = a + b, [key] = {first}}}
    values.named = values.named + 1
    values[key] = values[key] + {second}
    local total = 0
    for position, value in ipairs(values) do total = total + position + value end
    return total + values.named + values[key]
end
print(calculate({first}, {second}))
"""
    if kind == 2:
        return f"""local counter = {first}
--@lurith-vm
local function calculate(amount)
    counter = counter + amount
    local function normalize(value) return math.abs(value) + 1 end
    return normalize(counter)
end
print(calculate({second}), calculate({limit}), counter)
"""
    if kind == 3:
        return f"""--@lurith-vm
local function values(value) return value, value + {first}, value + {second} end
local a, b, c = values({limit})
print(a, b, c)
"""
    return f"""--@lurith-no-vm
local function native(prefix, ...) return prefix, ... end
--@lurith-vm
local function forward(prefix, ...) return native(prefix, ...) end
print(forward({first}, {second}, {limit}))
"""


def run_program(runtime: str, path: Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run([runtime, str(path)], capture_output=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Grammar-style differential fuzzing for Lurith.")
    parser.add_argument("--lua51", default=shutil.which("lua"))
    parser.add_argument("--luau", default=shutil.which("luau"))
    parser.add_argument("--cases", type=int, default=100)
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--configs", default="high,very-high")
    args = parser.parse_args()
    if args.cases < 1:
        parser.error("--cases must be positive")
    configs = [value.strip() for value in args.configs.split(",") if value.strip()]
    unknown = [value for value in configs if value not in CONFIGS]
    if unknown:
        parser.error(f"unknown configs: {', '.join(unknown)}")
    runtimes = [("lua51", args.lua51), ("luau", args.luau)]
    runtimes = [(dialect, runtime) for dialect, runtime in runtimes if runtime]
    if not runtimes:
        parser.error("provide --lua51 and/or --luau")

    rng = random.Random(args.seed)
    checks = 0
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for case_index in range(args.cases):
            source = generate_program(rng, case_index)
            for dialect, runtime in runtimes:
                extension = ".luau" if dialect == "luau" else ".lua"
                original = root / f"case-{case_index}{extension}"
                original.write_text(source, encoding="utf-8")
                expected = run_program(runtime, original)
                if expected.returncode != 0:
                    raise RuntimeError(
                        f"generated source failed: case={case_index} dialect={dialect}: {expected.stderr!r}"
                    )
                for config_index, config in enumerate(configs):
                    obfuscator = Obfuscator(config, dialect, seed=args.seed + case_index * 31 + config_index)
                    result = obfuscator.obfuscate(source)
                    output = root / f"case-{case_index}-{config}{extension}"
                    output.write_text(result.source, encoding="utf-8")
                    actual = run_program(runtime, output)
                    if actual.returncode != 0 or actual.stdout != expected.stdout:
                        raise RuntimeError(
                            f"fuzz mismatch case={case_index} dialect={dialect} config={config}\n"
                            f"expected={expected.stdout!r}\nactual={actual.stdout!r}\nstderr={actual.stderr!r}"
                        )
                    checks += 1
    print(f"Grammar differential checks passed: {checks}/{checks} (seed={args.seed})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
