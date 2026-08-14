from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from benchmarks.audit_report import render_audit_markdown
from benchmarks.audit_runner import audit_json, compare_audit_results, run_audit_benchmark

ROOT = Path(__file__).resolve().parent
BASELINE_DIR = ROOT / "benchmarks" / "baselines" / "4.2.2"
BASELINE = BASELINE_DIR / "audit.json"
SUMMARY = BASELINE_DIR / "audit.md"
LOCK = BASELINE_DIR / "audit.sha256"


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure feature-level structural leakage across generated outputs.")
    parser.add_argument("--record-baseline", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    if args.record_baseline and any(path.exists() for path in (BASELINE, SUMMARY, LOCK)):
        parser.error("audit baseline already exists")
    output = BASELINE if args.record_baseline else (args.output or ROOT / "benchmark-results" / "audit.json")
    summary_path = SUMMARY if args.record_baseline else (args.summary or output.with_suffix(".md"))
    result = run_audit_benchmark(ROOT)
    comparison = None
    if args.compare:
        previous = json.loads(args.compare.read_text(encoding="utf-8"))
        comparison = compare_audit_results(previous, result)
        comparison_path = output.with_name(output.stem + ".comparison.json")
        comparison_path.parent.mkdir(parents=True, exist_ok=True)
        comparison_path.write_text(json.dumps(comparison, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    payload = audit_json(result)
    digest = hashlib.sha256(payload.encode()).hexdigest()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(payload, encoding="utf-8")
    summary_path.write_text(render_audit_markdown(result, comparison), encoding="utf-8")
    if args.record_baseline:
        LOCK.write_text(f"{digest}  {BASELINE.name}\n", encoding="utf-8")
    print(f"Result: {output}")
    print(f"Summary: {summary_path}")
    print(f"SHA-256: {digest}")
    print(f"Status: {result['status']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
