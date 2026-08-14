from __future__ import annotations

import argparse
import subprocess
import tempfile
import time
from pathlib import Path
from statistics import mean

from lurith import CONFIGS, Obfuscator

SOURCE = """--@lurith-vm
local function score(base, multiplier)
    local total = 17
    for index = 1, multiplier do total = total + base end
    if total > 1000000 then total = 1000000 end
    return total
end

local checksum = 0
for iteration = 1, 20000 do checksum = checksum + score(iteration % 97, 3) end
print(checksum)
"""


def execute(runtime: str, path: Path) -> tuple[float, bytes]:
    started = time.perf_counter()
    completed = subprocess.run([runtime, str(path)], capture_output=True, check=True)
    return (time.perf_counter() - started) * 1000, completed.stdout


def peak_memory_kib(runtime: str, path: Path, directory: Path) -> int | None:
    del directory  # Kept in the signature for compatibility with older profiling scripts.
    process = subprocess.Popen([runtime, str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    status_path = Path(f"/proc/{process.pid}/status")
    peak = 0
    while process.poll() is None:
        try:
            for line in status_path.read_text(encoding="utf-8").splitlines():
                if line.startswith(("VmHWM:", "VmRSS:")):
                    peak = max(peak, int(line.split()[1]))
        except (FileNotFoundError, OSError, ValueError):
            pass
        time.sleep(0.002)
    return peak or None


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure Lurith compile and runtime overhead.")
    parser.add_argument("--runtime", required=True, help="Path to a Lua 5.1 or Luau executable")
    parser.add_argument("--dialect", choices=("lua51", "luau"), default="lua51")
    parser.add_argument("--iterations", type=int, default=5, help="Runtime repetitions per config")
    args = parser.parse_args()
    if args.iterations < 1:
        parser.error("--iterations must be positive")

    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        original = directory / ("original.luau" if args.dialect == "luau" else "original.lua")
        original.write_text(SOURCE, encoding="utf-8")
        baseline_samples = [execute(args.runtime, original) for _ in range(args.iterations)]
        baseline_ms = mean(sample[0] for sample in baseline_samples)
        expected = baseline_samples[0][1]
        print(f"baseline runtime: {baseline_ms:.2f} ms")
        print(
            f"{'config':<11} {'compile':>10} {'runtime':>10} {'slowdown':>9} "
            f"{'bytes':>10} {'ratio':>8} {'IR':>8} {'words':>8} {'packed':>8} {'fused':>7} {'KiB':>8}"
        )
        for index, config in enumerate(CONFIGS):
            started = time.perf_counter()
            result = Obfuscator(config, args.dialect, seed=10_000 + index).obfuscate(SOURCE)
            compile_ms = (time.perf_counter() - started) * 1000
            output = directory / f"{config}.lua"
            output.write_text(result.source, encoding="utf-8")
            samples = [execute(args.runtime, output) for _ in range(args.iterations)]
            if any(sample[1] != expected for sample in samples):
                raise RuntimeError(f"observable output mismatch for {config}")
            runtime_ms = mean(sample[0] for sample in samples)
            memory = peak_memory_kib(args.runtime, output, directory)
            memory_text = f"{memory:,}" if memory is not None else "n/a"
            print(
                f"{config:<11} {compile_ms:>9.2f}ms {runtime_ms:>9.2f}ms {runtime_ms / baseline_ms:>8.2f}x "
                f"{result.output_bytes:>10,} {result.output_bytes / result.input_bytes:>7.2f}x "
                f"{result.ir_instruction_count:>8,} {result.bytecode_word_count:>8,} "
                f"{result.packed_bytecode_bytes:>8,} {result.fused_instruction_count:>7,} {memory_text:>8}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
