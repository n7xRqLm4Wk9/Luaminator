from __future__ import annotations

import argparse
import sys
from pathlib import Path

from lurith import CONFIGS, VM_FAMILIES, Obfuscator


def main() -> int:
    parser = argparse.ArgumentParser(description="Obfuscate a Lua 5.1 or Luau source file locally.")
    parser.add_argument("input", type=Path)
    parser.add_argument("-o", "--output", type=Path)
    parser.add_argument("-c", "--config", choices=CONFIGS, default="normal")
    parser.add_argument("-d", "--dialect", choices=("lua51", "luau"), default="lua51")
    parser.add_argument(
        "--vm-family",
        choices=VM_FAMILIES,
        default="auto",
        help="Named existing VM profile family (source directive may select one when this is auto)",
    )
    parser.add_argument("--seed", type=int, help="Deterministic seed for testing only")
    parser.add_argument(
        "--environment-assertions",
        choices=("off", "roblox"),
        default="off",
        help="Optional capability assertion profile",
    )
    args = parser.parse_args()

    try:
        source = args.input.read_text(encoding="utf-8-sig")
        result = Obfuscator(
            args.config,
            args.dialect,
            seed=args.seed,
            environment_assertions=args.environment_assertions,
            vm_family=args.vm_family,
        ).obfuscate(source)
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    output = args.output
    if output is None:
        output = args.input.with_name(args.input.stem + ".lurith.txt")
    output.write_text(result.source, encoding="utf-8")
    print(
        f"wrote {output} ({result.config}, {result.virtualized_literals} literals, "
        f"{result.masked_integers} integers, {result.renamed_locals} locals, "
        f"{result.virtualized_functions} functions, {result.ir_instruction_count} IR instructions, "
        f"{result.bytecode_word_count} words, {result.packed_bytecode_bytes} packed bytes, "
        f"{result.fused_instruction_count} fused, {result.opaque_predicates} opaque, "
        f"{result.flattened_native_statements} flattened, VM family {result.vm_family}, "
        f"{result.expanded_macros} macros, {result.input_bytes} -> {result.output_bytes} bytes)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
