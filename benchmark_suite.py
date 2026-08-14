from __future__ import annotations

import argparse
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from benchmarks.corpus import CorpusError, load_corpus
from benchmarks.report import compare_results, load_result, render_markdown
from benchmarks.runner import run_benchmark, write_result
from lurith import CONFIGS, __version__

PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_MANIFEST = PROJECT_ROOT / "benchmarks" / "corpus" / "manifest.json"
BASELINE_DIRECTORY = PROJECT_ROOT / "benchmarks" / "baselines" / "4.2.2"


def _configs(value: str) -> tuple[str, ...]:
    configs = tuple(part.strip() for part in value.split(",") if part.strip())
    if not configs:
        raise argparse.ArgumentTypeError("at least one config is required")
    unknown = [config for config in configs if config not in CONFIGS]
    if unknown:
        raise argparse.ArgumentTypeError(f"unknown configs: {', '.join(unknown)}")
    if len(set(configs)) != len(configs):
        raise argparse.ArgumentTypeError("configs cannot be repeated")
    return configs


def _default_output() -> Path:
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return PROJECT_ROOT / "benchmark-results" / f"benchmark-{timestamp}.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=("Run the unified Lurith correctness, compatibility, performance, audit, and tamper benchmark.")
    )
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--lua51", type=Path, help="Path to a PUC Lua 5.1 runtime")
    parser.add_argument("--luau", type=Path, help="Path to the official Luau CLI")
    parser.add_argument("--lua51-label", default=None, help="Human-readable runtime label, e.g. 'PUC Lua 5.1.5'")
    parser.add_argument("--luau-label", default=None, help="Human-readable runtime label, e.g. 'Luau 0.733'")
    parser.add_argument("--configs", type=_configs, default=tuple(CONFIGS), help="Comma-separated config list")
    parser.add_argument("--transform-iterations", type=int, default=3)
    parser.add_argument("--runtime-iterations", type=int, default=5)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--no-tamper", action="store_true", help="Skip tamper smoke probes")
    parser.add_argument("--output", type=Path, help="Machine-readable JSON output path")
    parser.add_argument("--summary", type=Path, help="Human-readable Markdown output path")
    parser.add_argument("--compare", type=Path, help="Compare every cell with an existing result JSON")
    parser.add_argument(
        "--record-baseline",
        action="store_true",
        help="Write the immutable 4.2.2 baseline; refuses to overwrite an existing baseline",
    )
    parser.add_argument(
        "--allow-incomplete",
        action="store_true",
        help="Return success when runtime evidence is unavailable (never changes unavailable into pass)",
    )
    return parser


def _validate_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.transform_iterations < 1:
        parser.error("--transform-iterations must be positive")
    if args.runtime_iterations < 1:
        parser.error("--runtime-iterations must be positive")
    if args.warmups < 0:
        parser.error("--warmups cannot be negative")
    if args.record_baseline:
        if __version__ != "4.2.2":
            parser.error("the immutable baseline can only be recorded by Lurith 4.2.2")
        if args.configs != tuple(CONFIGS):
            parser.error("the immutable baseline requires every config in canonical order")
        if args.lua51 is None or args.luau is None:
            parser.error("the immutable baseline requires both --lua51 and --luau")
        if args.no_tamper:
            parser.error("the immutable baseline requires tamper smoke probes")
        baseline_result = BASELINE_DIRECTORY / "benchmark.json"
        if baseline_result.exists():
            parser.error(f"immutable baseline already exists: {baseline_result}")


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    _validate_args(parser, args)
    try:
        corpus = load_corpus(args.manifest)
    except CorpusError as exc:
        parser.error(str(exc))
    if args.record_baseline and corpus.baseline_version != "4.2.1":
        parser.error("benchmark corpus manifest is not the frozen 4.2.1 corpus")

    output = args.output or _default_output()
    if args.record_baseline:
        output = BASELINE_DIRECTORY / "benchmark.json"
    output = output.resolve()
    default_summary = BASELINE_DIRECTORY / "benchmark.md" if args.record_baseline else output.with_suffix(".md")
    summary_path = (args.summary or default_summary).resolve()
    if args.record_baseline:
        expected_summary = (BASELINE_DIRECTORY / "benchmark.md").resolve()
        if summary_path != expected_summary:
            parser.error("the immutable baseline summary path cannot be changed")
        reserved = [
            output,
            summary_path,
            BASELINE_DIRECTORY / "benchmark.sha256",
            BASELINE_DIRECTORY / "corpus-manifest.sha256",
        ]
        existing = [path for path in reserved if path.exists()]
        if existing:
            parser.error(f"immutable baseline file already exists: {existing[0]}")

    print(f"Running benchmark: {len(corpus.cases)} corpus cases × {len(args.configs)} configs")
    result = run_benchmark(
        project_root=PROJECT_ROOT,
        corpus=corpus,
        lua51_runtime=args.lua51,
        luau_runtime=args.luau,
        lua51_label=args.lua51_label,
        luau_label=args.luau_label,
        configs=args.configs,
        transform_iterations=args.transform_iterations,
        runtime_iterations=args.runtime_iterations,
        warmups=args.warmups,
        include_tamper=not args.no_tamper,
    )
    result["record"] = {
        "kind": "immutable-4.2.2-baseline" if args.record_baseline else "benchmark-run",
        "immutable": args.record_baseline,
    }

    comparison = None
    if args.compare:
        baseline = load_result(args.compare.resolve())
        comparison = compare_results(baseline, result)
        comparison_path = output.with_name(output.stem + ".comparison.json")
        comparison_path.parent.mkdir(parents=True, exist_ok=True)
        comparison_path.write_text(json.dumps(comparison, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Comparison: {comparison_path}")

    digest = write_result(output, result, refuse_overwrite=args.record_baseline)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    if args.record_baseline and summary_path.exists():
        raise FileExistsError(f"refusing to overwrite immutable baseline summary: {summary_path}")
    summary_path.write_text(render_markdown(result, comparison), encoding="utf-8")
    if args.record_baseline:
        lock_path = BASELINE_DIRECTORY / "benchmark.sha256"
        if lock_path.exists():
            raise FileExistsError(f"refusing to overwrite immutable baseline lock: {lock_path}")
        lock_path.write_text(f"{digest}  benchmark.json\n", encoding="utf-8")
        manifest_hash = hashlib.sha256(args.manifest.resolve().read_bytes()).hexdigest()
        (BASELINE_DIRECTORY / "corpus-manifest.sha256").write_text(
            f"{manifest_hash}  ../../corpus/manifest.json\n", encoding="utf-8"
        )

    print(f"Machine-readable result: {output}")
    print(f"Human-readable summary: {summary_path}")
    print(f"Result SHA-256: {digest}")
    print(f"Status: {result['summary']['status']}")
    if result["summary"]["status"] == "fail":
        return 1
    if result["summary"]["status"] == "incomplete" and not args.allow_incomplete:
        return 2
    if comparison and comparison["status_regressions"]:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
