from __future__ import annotations

import argparse
import hashlib
from datetime import UTC, datetime
from pathlib import Path

from benchmarks.structural_report import render_structural_markdown
from benchmarks.structural_runner import canonical_structural_json, run_structural_benchmark

ROOT = Path(__file__).resolve().parent
BASELINE_DIR = ROOT / "benchmarks" / "baselines" / "4.2.2"
BASELINE_RESULT = BASELINE_DIR / "structure.json"
BASELINE_SUMMARY = BASELINE_DIR / "structure.md"
BASELINE_LOCK = BASELINE_DIR / "structure.sha256"


def _default_output() -> Path:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return ROOT / "benchmark-results" / f"structure-{stamp}.json"


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark structural recovery and canonical normalization.")
    parser.add_argument("--lua51", type=Path)
    parser.add_argument("--luau", type=Path)
    parser.add_argument("--runtime-iterations", type=int, default=3)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--record-baseline", action="store_true")
    args = parser.parse_args()
    if args.runtime_iterations < 1:
        parser.error("--runtime-iterations must be positive")
    if args.record_baseline and (args.lua51 is None or args.luau is None):
        parser.error("the structural baseline requires both --lua51 and --luau")
    if args.lua51 is None and args.luau is None:
        parser.error("provide --lua51 and/or --luau")
    if args.record_baseline:
        existing = [path for path in (BASELINE_RESULT, BASELINE_SUMMARY, BASELINE_LOCK) if path.exists()]
        if existing:
            parser.error(f"structural baseline already exists: {existing[0]}")
    output = BASELINE_RESULT if args.record_baseline else (args.output or _default_output()).resolve()
    summary = BASELINE_SUMMARY if args.record_baseline else (args.summary or output.with_suffix(".md")).resolve()

    print("Running structural recovery benchmark...")
    result = run_structural_benchmark(
        project_root=ROOT,
        lua51_runtime=args.lua51,
        luau_runtime=args.luau,
        runtime_iterations=args.runtime_iterations,
    )
    payload = canonical_structural_json(result)
    digest = hashlib.sha256(payload.encode()).hexdigest()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(payload, encoding="utf-8")
    summary.write_text(render_structural_markdown(result), encoding="utf-8")
    if args.record_baseline:
        BASELINE_LOCK.write_text(f"{digest}  {output.name}\n", encoding="utf-8")
    print(f"Machine-readable result: {output}")
    print(f"Human-readable summary: {summary}")
    print(f"Result SHA-256: {digest}")
    print(f"Status: {result['summary']['status']}")
    return 0 if result["summary"]["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
