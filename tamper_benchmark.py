from __future__ import annotations

import argparse
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from benchmarks.runner import canonical_json
from benchmarks.tamper_report import compare_tamper_results, load_tamper_result, render_tamper_markdown
from benchmarks.tamper_runner import run_tamper_benchmark

PROJECT_ROOT = Path(__file__).resolve().parent
BASELINE_DIRECTORY = PROJECT_ROOT / "benchmarks" / "baselines" / "4.2.2"
BASELINE_RESULT = BASELINE_DIRECTORY / "tamper.json"
BASELINE_SUMMARY = BASELINE_DIRECTORY / "tamper.md"
BASELINE_LOCK = BASELINE_DIRECTORY / "tamper.sha256"


def _default_output() -> Path:
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return PROJECT_ROOT / "benchmark-results" / f"tamper-{timestamp}.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run deterministic adversarial mutations against the frozen 4.2.2 function-VM output, "
            "with crash-safe outcome classification and detector attribution."
        )
    )
    parser.add_argument("--lua51", type=Path, help="Path to PUC Lua 5.1")
    parser.add_argument("--luau", type=Path, help="Path to the official Luau CLI")
    parser.add_argument("--lua51-label", default=None)
    parser.add_argument("--luau-label", default=None)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--compare", type=Path, help="Compare against an earlier tamper result JSON")
    parser.add_argument(
        "--candidate",
        action="store_true",
        help="Allow an engine fingerprint different from frozen 4.2.2 for candidate comparison",
    )
    parser.add_argument(
        "--record-baseline",
        action="store_true",
        help="Write the immutable 4.2.2 tamper baseline and refuse to overwrite it",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.record_baseline:
        if args.candidate:
            parser.error("--record-baseline and --candidate cannot be combined")
        if args.lua51 is None or args.luau is None:
            parser.error("the immutable tamper baseline requires both --lua51 and --luau")
        existing = [path for path in (BASELINE_RESULT, BASELINE_SUMMARY, BASELINE_LOCK) if path.exists()]
        if existing:
            parser.error(f"immutable tamper baseline file already exists: {existing[0]}")
    if args.lua51 is None and args.luau is None:
        parser.error("provide --lua51 and/or --luau")

    output = BASELINE_RESULT if args.record_baseline else (args.output or _default_output()).resolve()
    default_summary = BASELINE_SUMMARY if args.record_baseline else output.with_suffix(".md")
    summary_path = (args.summary or default_summary).resolve()
    if args.record_baseline and summary_path != BASELINE_SUMMARY.resolve():
        parser.error("the immutable tamper summary path cannot be changed")

    print("Running adversarial tamper benchmark against frozen 4.2.2...")
    try:
        result = run_tamper_benchmark(
            project_root=PROJECT_ROOT,
            lua51_runtime=args.lua51,
            luau_runtime=args.luau,
            lua51_label=args.lua51_label,
            luau_label=args.luau_label,
            require_baseline_engine=not args.candidate,
        )
    except RuntimeError as exc:
        parser.error(str(exc))
    result["record"] = {
        "kind": "immutable-4.2.2-tamper-baseline" if args.record_baseline else "tamper-run",
        "immutable": args.record_baseline,
    }

    comparison = None
    if args.compare:
        comparison = compare_tamper_results(load_tamper_result(args.compare.resolve()), result)
        comparison_path = output.with_name(output.stem + ".comparison.json")
        comparison_path.parent.mkdir(parents=True, exist_ok=True)
        comparison_path.write_text(json.dumps(comparison, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Comparison: {comparison_path}")

    payload = canonical_json(result)
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    output.parent.mkdir(parents=True, exist_ok=True)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    if args.record_baseline and any(path.exists() for path in (output, summary_path, BASELINE_LOCK)):
        raise FileExistsError("refusing to overwrite immutable tamper baseline")
    output.write_text(payload, encoding="utf-8")
    summary_path.write_text(render_tamper_markdown(result, comparison), encoding="utf-8")
    if args.record_baseline:
        BASELINE_LOCK.write_text(f"{digest}  {output.name}\n", encoding="utf-8")

    print(f"Machine-readable result: {output}")
    print(f"Human-readable summary: {summary_path}")
    print(f"Result SHA-256: {digest}")
    print(f"Framework status: {result['summary']['status']}")
    print(f"Weak boundary cells: {result['summary']['weak_boundary_count']}")
    return 0 if result["summary"]["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
