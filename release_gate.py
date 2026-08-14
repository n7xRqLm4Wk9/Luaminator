from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from benchmarks.report import compare_results
from benchmarks.tamper_report import compare_tamper_results


@dataclass(frozen=True, slots=True)
class ReleaseGate:
    gate_id: str
    subsystem: str
    metric: str
    threshold: str
    baseline: Any
    candidate: Any
    delta: Any
    passed: bool
    evidence: str


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _median_execution(case: dict[str, Any], config: str) -> tuple[float, float | None, int]:
    variant = next(value for value in case["variants"] if value["config"] == config)
    runtime = float(variant["generated_execution"]["duration_ms"]["median"])
    memory_record = variant["generated_execution"].get("peak_rss_kib")
    memory = float(memory_record["median"]) if memory_record else None
    output = int(variant["transformation"]["metrics"]["output_bytes"])
    return runtime, memory, output


def evaluate_release(root: Path, candidate_dir: Path) -> dict[str, Any]:
    baseline_dir = root / "benchmarks" / "baselines" / "4.2.2"
    benchmark_base = _load(baseline_dir / "benchmark.json")
    tamper_base = _load(baseline_dir / "tamper.json")
    structure_base = _load(baseline_dir / "structure.json")
    constants_base = _load(baseline_dir / "constants.json")
    packing_base = _load(baseline_dir / "packing.json")
    audit_base = _load(baseline_dir / "audit.json")

    benchmark_result = _load(candidate_dir / "benchmark.json")
    tamper_result = _load(candidate_dir / "tamper.json")
    structure_result = _load(candidate_dir / "structure.json")
    constants_result = _load(candidate_dir / "constants.json")
    packing_result = _load(candidate_dir / "packing.json")
    metamorphic_result = _load(candidate_dir / "metamorphic.json")
    audit_result = _load(candidate_dir / "audit.json")
    complexity_result = _load(candidate_dir / "complexity.json")
    tests = _load(candidate_dir / "tests.json")

    gates: list[ReleaseGate] = []

    def add(
        gate_id: str,
        subsystem: str,
        metric: str,
        threshold: str,
        baseline: Any,
        candidate: Any,
        delta: Any,
        passed: bool,
        evidence: str,
    ) -> None:
        gates.append(
            ReleaseGate(
                gate_id,
                subsystem,
                metric,
                threshold,
                baseline,
                candidate,
                delta,
                passed,
                evidence,
            )
        )

    add(
        "version.release",
        "release identity",
        "candidate public version",
        "exactly 4.2.3",
        "4.2.2",
        benchmark_result["release"],
        None,
        benchmark_result["release"] == "4.2.3",
        "benchmark.json",
    )

    evidence_versions = {
        name: record["release"]
        for name, record in (
            ("benchmark", benchmark_result),
            ("tamper", tamper_result),
            ("structure", structure_result),
            ("constants", constants_result),
            ("packing", packing_result),
            ("metamorphic", metamorphic_result),
            ("audit", audit_result),
            ("complexity", complexity_result),
        )
    }
    add(
        "version.evidence",
        "release identity",
        "all candidate evidence versions",
        "all exactly 4.2.3",
        None,
        evidence_versions,
        None,
        set(evidence_versions.values()) == {"4.2.3"},
        "benchmark.json..complexity.json",
    )

    benchmark_comparison = compare_results(benchmark_base, benchmark_result)
    compared_cells = [cell for cell in benchmark_comparison["cells"] if cell["status"] == "compared"]
    output_deltas = [
        cell["delta"]["output_percent"] * 100 for cell in compared_cells if cell["delta"]["output_percent"] is not None
    ]
    add(
        "correctness.benchmark",
        "correctness/compatibility",
        "Benchmark suite exact observable correctness",
        "160/160 and zero status regressions",
        benchmark_base["summary"]["correctness_passed"],
        benchmark_result["summary"]["correctness_passed"],
        benchmark_result["summary"]["correctness_passed"] - benchmark_base["summary"]["correctness_passed"],
        benchmark_result["summary"]["correctness_passed"] == benchmark_result["summary"]["variant_cells"]
        and not benchmark_comparison["status_regressions"],
        "benchmark.json",
    )
    add(
        "compatibility.runtimes",
        "correctness/compatibility",
        "Lua 5.1 + Luau compatibility",
        "all available cells pass",
        benchmark_base["summary"]["compatibility_passed"],
        benchmark_result["summary"]["compatibility_passed"],
        benchmark_result["summary"]["compatibility_passed"] - benchmark_base["summary"]["compatibility_passed"],
        benchmark_result["summary"]["compatibility_passed"] == benchmark_result["summary"]["variant_cells"],
        "benchmark.json",
    )
    add(
        "size.max-cell",
        "output size",
        "maximum per-cell output increase",
        "<= 15%",
        0.0,
        max(output_deltas),
        max(output_deltas),
        max(output_deltas) <= 15.0,
        "benchmark.json",
    )

    # Stable, sustained workload gates. Short-case timings are intentionally not release gates.
    workload_base = {
        (case["dialect"], variant["config"]): (case, variant)
        for case in benchmark_base["case_runs"]
        if case["case_id"] == "runtime-workload"
        for variant in case["variants"]
    }
    workload_candidate = {
        (case["dialect"], variant["config"]): (case, variant)
        for case in benchmark_result["case_runs"]
        if case["case_id"] == "runtime-workload"
        for variant in case["variants"]
    }
    runtime_deltas = []
    memory_deltas = []
    workload_output_deltas = []
    for key, (base_case, _) in workload_base.items():
        dialect, config = key
        candidate_case, _ = workload_candidate[key]
        base_runtime, base_memory, base_output = _median_execution(base_case, config)
        cand_runtime, cand_memory, cand_output = _median_execution(candidate_case, config)
        runtime_deltas.append((cand_runtime / base_runtime - 1) * 100)
        workload_output_deltas.append((cand_output / base_output - 1) * 100)
        if base_memory and cand_memory:
            memory_deltas.append((cand_memory / base_memory - 1) * 100)
    add(
        "performance.runtime",
        "execution performance",
        "maximum sustained workload runtime increase",
        "<= 20%",
        0.0,
        max(runtime_deltas),
        max(runtime_deltas),
        max(runtime_deltas) <= 20.0,
        "benchmark.json",
    )
    add(
        "performance.memory",
        "memory",
        "maximum sampled sustained-workload RSS increase",
        "<= 15% where measurable",
        0.0,
        max(memory_deltas) if memory_deltas else None,
        max(memory_deltas) if memory_deltas else None,
        not memory_deltas or max(memory_deltas) <= 15.0,
        "benchmark.json",
    )
    add(
        "size.workload",
        "output size",
        "maximum sustained-workload output increase",
        "<= 10%",
        0.0,
        max(workload_output_deltas),
        max(workload_output_deltas),
        max(workload_output_deltas) <= 10.0,
        "benchmark.json",
    )
    startup_deltas = []
    for dialect in ("lua51", "luau"):
        base = benchmark_base["startup"][dialect]["duration_ms"]["median"]
        cand = benchmark_result["startup"][dialect]["duration_ms"]["median"]
        startup_deltas.append(
            {
                "dialect": dialect,
                "percent": (cand / base - 1) * 100,
                "absolute_ms": cand - base,
            }
        )
    startup_passed = all(value["percent"] <= 25.0 or value["absolute_ms"] <= 1.0 for value in startup_deltas)
    add(
        "performance.startup",
        "startup",
        "no-op runtime startup delta",
        "each runtime <= 25% or <= 1.0 ms absolute (process-noise floor)",
        0.0,
        startup_deltas,
        None,
        startup_passed,
        "benchmark.json",
    )

    tamper_comparison = compare_tamper_results(tamper_base, tamper_result)
    base_detection = tamper_base["summary"]["total"]["harmful_detection_rate"]
    candidate_detection = tamper_result["summary"]["total"]["harmful_detection_rate"]
    add(
        "tamper.detection",
        "tamper resistance",
        "harmful explicit detection rate",
        ">= 4.2.2 baseline",
        base_detection,
        candidate_detection,
        (candidate_detection - base_detection) * 100,
        candidate_detection >= base_detection and tamper_comparison["regressed_cells"] == 0,
        "tamper.json",
    )
    add(
        "tamper.false-positive",
        "tamper resistance",
        "benign false positives",
        "0",
        tamper_base["summary"]["total"]["false_positives"],
        tamper_result["summary"]["total"]["false_positives"],
        0,
        tamper_result["summary"]["total"]["false_positives"] == 0,
        "tamper.json",
    )

    base_features = structure_base["summary"]["features"]
    candidate_features = structure_result["summary"]["features"]
    for gate_id, feature in (
        ("structural.used-opcodes", "used_opcode_meanings"),
        ("structural.all-handlers", "all_handler_meanings"),
    ):
        base = base_features[feature]["mean"]
        cand = candidate_features[feature]["mean"]
        add(
            gate_id,
            "structural recovery",
            feature,
            "candidate recovery <= 4.2.2",
            base,
            cand,
            (cand - base) * 100,
            cand <= base,
            "structure.json",
        )
    for feature in ("instruction_boundaries_exact", "basic_blocks", "control_flow_edges"):
        cand = candidate_features[feature]["mean"]
        add(
            f"structural.{feature}",
            "structural recovery",
            feature,
            "measurement remains complete (1.0)",
            base_features[feature]["mean"],
            cand,
            cand - base_features[feature]["mean"],
            cand == 1.0,
            "structure.json",
        )
    auto_high_canonical = structure_result["summary"]["groups"]["auto-high"]["canonical_variants"]
    auto_vh_canonical = structure_result["summary"]["groups"]["auto-very-high"]["canonical_variants"]
    add(
        "structural.organizations",
        "VM diversification",
        "canonical auto execution organizations",
        ">= 2 for high and very-high",
        1,
        min(auto_high_canonical, auto_vh_canonical),
        min(auto_high_canonical, auto_vh_canonical) - 1,
        auto_high_canonical >= 2 and auto_vh_canonical >= 2,
        "structure.json",
    )

    constant_recovery_rate = constants_result["summary"]["final_straightforward_recovery_rate"]
    add(
        "constants.final",
        "constant recovery",
        "final straightforward fixed-constant recovery",
        "<= baseline and <= 10%",
        constants_base["summary"]["final_straightforward_recovery_rate"],
        constant_recovery_rate,
        (constant_recovery_rate - constants_base["summary"]["final_straightforward_recovery_rate"]) * 100,
        constant_recovery_rate <= constants_base["summary"]["final_straightforward_recovery_rate"]
        and constant_recovery_rate <= 0.10,
        "constants.json",
    )

    packed_variant = next(value for value in packing_result["variants"] if value["representation"] == "packed")
    decode_ok = all(
        counts["called_41_times"] == 1 and counts["never_called"] == 0
        for counts in packed_variant["decode_counts"].values()
    )
    add(
        "packing.cache",
        "packing/cache",
        "lazy decode count",
        "1 when used, 0 when unused",
        packing_base["variants"][1]["decode_counts"],
        packed_variant["decode_counts"],
        None,
        decode_ok,
        "packing.json",
    )
    final_premium = packing_result["comparison"]["final_output_delta_percent"]
    baseline_final_premium = packing_base["comparison"]["final_output_delta_percent"]
    direct_premium = packing_result["comparison"]["direct_source_delta_percent"]
    baseline_direct_premium = packing_base["comparison"]["direct_source_delta_percent"]
    add(
        "packing.explicit-cost",
        "packing/cache",
        "explicit packed output premium",
        "direct source <= baseline; final output <= baseline + 0.25 percentage points",
        {"direct": baseline_direct_premium, "final": baseline_final_premium},
        {"direct": direct_premium, "final": final_premium},
        {"direct": direct_premium - baseline_direct_premium, "final": final_premium - baseline_final_premium},
        direct_premium <= baseline_direct_premium and final_premium <= baseline_final_premium + 0.25,
        "packing.json",
    )

    add(
        "metamorphic.matrix",
        "metamorphic correctness",
        "all profile/variant runtime checks",
        "all pass; >= 750 checks",
        None,
        f"{metamorphic_result['summary']['passed']}/{metamorphic_result['summary']['checks']}",
        None,
        metamorphic_result["summary"]["failed"] == 0 and metamorphic_result["summary"]["checks"] >= 750,
        "metamorphic.json",
    )

    stable_fingerprints = sum(len(report["stable_fingerprints"]) for report in audit_result["final_reports"])
    add(
        "audit.stable-fingerprints",
        "output audit",
        "known stable runtime fingerprints",
        "0",
        sum(len(report["stable_fingerprints"]) for report in audit_base["final_reports"]),
        stable_fingerprints,
        None,
        stable_fingerprints == 0,
        "audit.json",
    )
    add(
        "audit.constants",
        "output audit",
        "final straightforward constants",
        "0%",
        audit_base["features"]["constant_recovery"]["final_straightforward_fixed_rate"],
        audit_result["features"]["constant_recovery"]["final_straightforward_fixed_rate"],
        0,
        audit_result["features"]["constant_recovery"]["final_straightforward_fixed_rate"] == 0,
        "audit.json",
    )

    complexity_ok = (
        not complexity_result["configuration_usage"]["unused_obfuscation_fields"]
        and not complexity_result["configuration_usage"]["unused_profile_fields"]
        and not complexity_result["duplicate_function_bodies"]
        and not complexity_result["implementation_test_patterns"]
    )
    add(
        "complexity.audit",
        "complexity",
        "unused fields/duplicates/layout tests",
        "all empty",
        None,
        {
            "unused_config": complexity_result["configuration_usage"]["unused_obfuscation_fields"],
            "unused_profile": complexity_result["configuration_usage"]["unused_profile_fields"],
            "duplicates": len(complexity_result["duplicate_function_bodies"]),
            "layout_tests": len(complexity_result["implementation_test_patterns"]),
        },
        None,
        complexity_ok,
        "complexity.json",
    )

    for name, expected_minimum in (
        ("unit", 190),
        ("differential", 55),
        ("fuzz", 400),
        ("metamorphic", 750),
    ):
        record = tests[name]
        add(
            f"tests.{name}",
            "test gates",
            f"{name} checks",
            f"pass and >= {expected_minimum}",
            None,
            record,
            None,
            record["passed"] and record["checks"] >= expected_minimum,
            "tests.json",
        )
    add(
        "tests.lint-compile",
        "test gates",
        "Ruff and Python compilation",
        "both pass",
        None,
        {"ruff": tests["ruff"], "compile": tests["compile"]},
        None,
        tests["ruff"]["passed"] and tests["compile"]["passed"],
        "tests.json",
    )

    passed = all(gate.passed for gate in gates)
    try:
        evidence_directory = candidate_dir.relative_to(root).as_posix()
    except ValueError:
        evidence_directory = str(candidate_dir)
    return {
        "schema_version": 1,
        "release": benchmark_result["release"],
        "baseline_release": "4.2.2",
        "candidate_engine_fingerprint": benchmark_result["baseline_identity"]["engine_fingerprint_sha256"],
        "status": "pass" if passed else "fail",
        "passed_gates": sum(gate.passed for gate in gates),
        "failed_gates": sum(not gate.passed for gate in gates),
        "gates": [asdict(gate) for gate in gates],
        "evidence_directory": evidence_directory,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate explicit Lurith 4.2.3 release gates.")
    parser.add_argument("candidate_dir", type=Path)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = evaluate_release(args.root.resolve(), args.candidate_dir.resolve())
    payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")
    return 0 if result["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
