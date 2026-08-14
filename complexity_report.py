from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from benchmarks.complexity_report import render_complexity_markdown
from benchmarks.runner import engine_fingerprint
from complexity_audit import run_complexity_audit
from lurith import __version__

ROOT = Path(__file__).resolve().parent
OUTPUT_DIR = ROOT / "benchmarks" / "runs" / "complexity"
RESULT = OUTPUT_DIR / "results.json"
SUMMARY = OUTPUT_DIR / "summary.md"
LOCK = OUTPUT_DIR / "results.sha256"


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit measured resistance per unit of implementation complexity.")
    parser.add_argument("--record", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--summary", type=Path)
    args = parser.parse_args()
    if args.record and any(path.exists() for path in (RESULT, SUMMARY, LOCK)):
        parser.error("complexity evidence already exists")
    output = RESULT if args.record else (args.output or ROOT / "benchmark-results" / "complexity.json")
    summary = SUMMARY if args.record else (args.summary or output.with_suffix(".md"))
    result = run_complexity_audit(ROOT)
    result["release"] = __version__
    result["engine_fingerprint_sha256"] = engine_fingerprint(ROOT)
    payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
    digest = hashlib.sha256(payload.encode()).hexdigest()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(payload, encoding="utf-8")
    summary.write_text(render_complexity_markdown(result), encoding="utf-8")
    if args.record:
        LOCK.write_text(f"{digest}  {RESULT.name}\n", encoding="utf-8")
    print(f"Result: {output}")
    print(f"Summary: {summary}")
    print(f"SHA-256: {digest}")
    print("Status: pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
