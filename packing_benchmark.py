from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

from benchmarks.packing_report import render_packing_markdown
from benchmarks.packing_runner import packing_json, run_packing_benchmark

ROOT = Path(__file__).resolve().parent
BASELINE_DIR = ROOT / "benchmarks" / "baselines" / "4.2.2"
BASELINE = BASELINE_DIR / "packing.json"
SUMMARY = BASELINE_DIR / "packing.md"
LOCK = BASELINE_DIR / "packing.sha256"


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark matched packed and table VM representations.")
    parser.add_argument("--lua51", type=Path, required=True)
    parser.add_argument("--luau", type=Path, required=True)
    parser.add_argument("--iterations", type=int, default=5)
    parser.add_argument("--record-baseline", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--summary", type=Path)
    args = parser.parse_args()
    if args.iterations < 1:
        parser.error("--iterations must be positive")
    if args.record_baseline and any(path.exists() for path in (BASELINE, SUMMARY, LOCK)):
        parser.error("packing baseline already exists")
    output = BASELINE if args.record_baseline else (args.output or ROOT / "benchmark-results" / "packing.json")
    summary = SUMMARY if args.record_baseline else (args.summary or output.with_suffix(".md"))
    result = run_packing_benchmark(
        project_root=ROOT,
        lua51_runtime=args.lua51,
        luau_runtime=args.luau,
        iterations=args.iterations,
    )
    payload = packing_json(result)
    digest = hashlib.sha256(payload.encode()).hexdigest()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(payload, encoding="utf-8")
    summary.write_text(render_packing_markdown(result), encoding="utf-8")
    if args.record_baseline:
        LOCK.write_text(f"{digest}  {BASELINE.name}\n", encoding="utf-8")
    print(f"Result: {output}")
    print(f"Summary: {summary}")
    print(f"SHA-256: {digest}")
    print(f"Status: {result['status']}")
    return 0 if result["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
