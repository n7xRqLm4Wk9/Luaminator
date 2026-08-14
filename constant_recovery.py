from __future__ import annotations

import argparse
import json
import math
from dataclasses import asdict, dataclass
from pathlib import Path

from lurith.lexer import decode_lua_string, lex
from lurith.vm_integrity import _parse_numeric_literal


@dataclass(frozen=True, slots=True)
class ConstantTarget:
    target_id: str
    category: str
    source_literal: str
    runtime_value: str | float


@dataclass(frozen=True, slots=True)
class ConstantScan:
    target_id: str
    category: str
    recovered: bool
    matching_literal_count: int
    representation: str


def _number_tokens(source: str) -> list[float]:
    values = []
    for token in lex(source):
        if token.kind != "number":
            continue
        try:
            values.append(_parse_numeric_literal(token.value))
        except (OverflowError, ValueError):
            continue
    return values


def _string_tokens(source: str) -> list[bytes]:
    values = []
    for token in lex(source):
        if token.kind != "string":
            continue
        decoded = decode_lua_string(token.value)
        if decoded is not None:
            values.append(decoded)
    return values


def scan_constants(source: str, targets: tuple[ConstantTarget, ...]) -> tuple[ConstantScan, ...]:
    strings = _string_tokens(source)
    numbers = _number_tokens(source)
    scans = []
    for target in targets:
        if target.category in {"string", "repeated-string", "large-string", "escaped-string", "table-string"}:
            expected = str(target.runtime_value).encode("utf-8")
            matches = sum(expected == value or expected in value for value in strings)
            representation = "plain decoded string literal"
        else:
            expected_number = float(target.runtime_value)
            matches = sum(
                value == expected_number or math.isnan(value) and math.isnan(expected_number) for value in numbers
            )
            representation = "direct numeric token"
        scans.append(
            ConstantScan(
                target_id=target.target_id,
                category=target.category,
                recovered=matches > 0,
                matching_literal_count=matches,
                representation=representation,
            )
        )
    return tuple(scans)


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan emitted Lua for straightforward constant recovery.")
    parser.add_argument("file", type=Path)
    parser.add_argument("--targets", type=Path, required=True, help="JSON list of ConstantTarget objects")
    args = parser.parse_args()
    targets = tuple(ConstantTarget(**record) for record in json.loads(args.targets.read_text(encoding="utf-8")))
    scans = scan_constants(args.file.read_text(encoding="utf-8"), targets)
    print(json.dumps([asdict(scan) for scan in scans], indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
