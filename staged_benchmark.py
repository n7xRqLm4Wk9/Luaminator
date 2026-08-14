from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

from benchmarks.staged_report import render_staged_markdown
from benchmarks.staged_runner import run_staged_benchmark, staged_json

ROOT = Path(__file__).resolve().parent
OUTPUT_DIR = ROOT / "benchmarks" / "runs" / "staged"
RESULT_PATH = OUTPUT_DIR / "results.json"
SUMMARY_PATH = OUTPUT_DIR / "summary.md"
LOCK_PATH = OUTPUT_DIR / "results.sha256"


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate the staged VM family against all prior gates.")
    parser.add_argument("--lua51", type=Path, required=True)
    parser.add_argument("--luau", type=Path, required=True)
    parser.add_argument("--runtime-iterations", type=int, default=5)
    parser.add_argument("--record", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--summary", type=Path)
    args = parser.parse_args()
    if args.runtime_iterations < 1:
        parser.error("--runtime-iterations must be positive")
    if args.record and any(path.exists() for path in (RESULT_PATH, SUMMARY_PATH, LOCK_PATH)):
        parser.error("staged VM evidence already exists and will not be overwritten")
    output = RESULT_PATH if args.record else (args.output or ROOT / "benchmark-results" / "staged.json")
    summary = SUMMARY_PATH if args.record else (args.summary or output.with_suffix(".md"))

    print("Running staged VM benchmark...")
    result = run_staged_benchmark(
        project_root=ROOT,
        lua51_runtime=args.lua51,
        luau_runtime=args.luau,
        runtime_iterations=args.runtime_iterations,
    )
    payload = staged_json(result)
    digest = hashlib.sha256(payload.encode()).hexdigest()
    output.parent.mkdir(parents=True, exist_ok=True)
    summary.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(payload, encoding="utf-8")
    summary.write_text(render_staged_markdown(result), encoding="utf-8")
    if args.record:
        LOCK_PATH.write_text(f"{digest}  {RESULT_PATH.name}\n", encoding="utf-8")
    print(f"Result: {output}")
    print(f"Summary: {summary}")
    print(f"SHA-256: {digest}")
    print(f"Status: {result['status']}")
    return 0 if result["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
