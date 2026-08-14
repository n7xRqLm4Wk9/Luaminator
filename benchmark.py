from __future__ import annotations

import argparse
import time
from statistics import mean

from lurith import CONFIGS, Obfuscator

SAMPLE = """local function score(name, base, multiplier)
    local message = "player:" .. name .. ":score"
    local total = base * multiplier + 17
    return message, total
end

local results = {}
for index = 1, 100 do
    local label, value = score("example-user", index, 3)
    results[index] = {label = label, value = value}
end
return results
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark Lurith configs on a representative Lua chunk.")
    parser.add_argument("--iterations", type=int, default=10)
    args = parser.parse_args()
    if args.iterations < 1:
        parser.error("--iterations must be positive")

    input_size = len(SAMPLE.encode("utf-8"))
    print(f"input: {input_size} bytes · iterations: {args.iterations}")
    print(
        f"{'config':<11} {'avg ms':>10} {'output':>10} {'ratio':>9} "
        f"{'locals':>8} {'literals':>10} {'IR':>8} {'words':>8} {'packed':>8} {'fused':>7}"
    )
    for config in CONFIGS:
        durations: list[float] = []
        result = None
        for iteration in range(args.iterations):
            started = time.perf_counter()
            result = Obfuscator(config, "lua51", seed=10_000 + iteration).obfuscate(SAMPLE)
            durations.append((time.perf_counter() - started) * 1000)
        assert result is not None
        ratio = result.output_bytes / result.input_bytes
        print(
            f"{config:<11} {mean(durations):>10.2f} {result.output_bytes:>10,} "
            f"{ratio:>8.2f}x {result.renamed_locals:>8} {result.virtualized_literals:>10} "
            f"{result.ir_instruction_count:>8,} {result.bytecode_word_count:>8,} "
            f"{result.packed_bytecode_bytes:>8,} {result.fused_instruction_count:>7,}"
        )


if __name__ == "__main__":
    main()
