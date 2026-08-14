from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from benchmarks.constant_report import render_constant_markdown
from benchmarks.constant_runner import (
    compare_constant_results,
    constant_json,
    run_constant_benchmark,
)

ROOT = Path(__file__).resolve().parent
BASELINE_DIR = ROOT / "benchmarks" / "baselines" / "4.2.2"
BASELINE = BASELINE_DIR / "constants.json"
BASELINE_SUMMARY = BASELINE_DIR / "constants.md"
BASELINE_LOCK = BASELINE_DIR / "constants.sha256"


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure source-to-runtime constant recoverability.")
    parser.add_argument("--lua51", type=Path, required=True)
    parser.add_argument("--luau", type=Path, required=True)
    parser.add_argument("--record-baseline", action="store_true")
    parser.add_argument("--candidate", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    if args.record_baseline and args.candidate:
        parser.error("baseline and candidate modes cannot be combined")
    if args.record_baseline and any(path.exists() for path in (BASELINE, BASELINE_SUMMARY, BASELINE_LOCK)):
        parser.error("constant-recovery baseline already exists")
    output = BASELINE if args.record_baseline else (args.output or ROOT / "benchmark-results" / "constants.json")
    summary_path = BASELINE_SUMMARY if args.record_baseline else (args.summary or output.with_suffix(".md"))
    result = run_constant_benchmark(
        project_root=ROOT,
        lua51_runtime=args.lua51,
        luau_runtime=args.luau,
    )
    comparison = None
    if args.compare:
        baseline = json.loads(args.compare.read_text(encoding="utf-8"))
        comparison = compare_constant_results(baseline, result)
        comparison_path = output.with_name(output.stem + ".comparison.json")
        comparison_path.parent.mkdir(parents=True, exist_ok=True)
        comparison_path.write_text(json.dumps(comparison, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    payload = constant_json(result)
    digest = hashlib.sha256(payload.encode()).hexdigest()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(payload, encoding="utf-8")
    summary_path.write_text(render_constant_markdown(result, comparison), encoding="utf-8")
    if args.record_baseline:
        BASELINE_LOCK.write_text(f"{digest}  {BASELINE.name}\n", encoding="utf-8")
    print(f"Result: {output}")
    print(f"Summary: {summary_path}")
    print(f"SHA-256: {digest}")
    print(f"Status: {result['summary']['status']}")
    return 0 if result["summary"]["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
