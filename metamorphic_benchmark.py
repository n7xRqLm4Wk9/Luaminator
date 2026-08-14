from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

from benchmarks.metamorphic_report import render_metamorphic_markdown
from benchmarks.metamorphic_runner import metamorphic_json, run_metamorphic_benchmark

ROOT = Path(__file__).resolve().parent
OUTPUT_DIR = ROOT / "benchmarks" / "runs" / "metamorphic"
RESULT = OUTPUT_DIR / "results.json"
SUMMARY = OUTPUT_DIR / "summary.md"
LOCK = OUTPUT_DIR / "results.sha256"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run fixed metamorphic equivalents across every relevant profile.")
    parser.add_argument("--lua51", type=Path, required=True)
    parser.add_argument("--luau", type=Path, required=True)
    parser.add_argument("--record", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--summary", type=Path)
    args = parser.parse_args()
    if args.record and any(path.exists() for path in (RESULT, SUMMARY, LOCK)):
        parser.error("metamorphic evidence already exists")
    output = RESULT if args.record else (args.output or ROOT / "benchmark-results" / "metamorphic.json")
    summary = SUMMARY if args.record else (args.summary or output.with_suffix(".md"))
    result = run_metamorphic_benchmark(
        project_root=ROOT,
        lua51_runtime=args.lua51,
        luau_runtime=args.luau,
    )
    payload = metamorphic_json(result)
    digest = hashlib.sha256(payload.encode()).hexdigest()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(payload, encoding="utf-8")
    summary.write_text(render_metamorphic_markdown(result), encoding="utf-8")
    if args.record:
        LOCK.write_text(f"{digest}  {RESULT.name}\n", encoding="utf-8")
    print(f"Result: {output}")
    print(f"Summary: {summary}")
    print(f"SHA-256: {digest}")
    print(f"Status: {result['summary']['status']}")
    return 0 if result["summary"]["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
