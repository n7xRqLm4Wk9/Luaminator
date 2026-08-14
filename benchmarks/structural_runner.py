from __future__ import annotations

import hashlib
import json
import platform
import statistics
import tempfile
from collections import defaultdict
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from lurith import __version__
from lurith.vm_schema import ALL_INSTRUCTIONS
from lurith.vm_validate import validate_encoded_bytecode
from structural_analyzer import RecoveredInstruction, _control_flow, analyze_structure

from .runner import engine_fingerprint
from .runtime import run_samples, runtime_metadata
from .tamper_capture import CapturedVm, TamperScenario, capture_vm

STRUCTURAL_SOURCE = """--@lurith-vm
local function calculate(value)
    local label = "score"
    local separator = ":"
    local total = value + 7
    for index = 1, 3 do
        total = total + index
    end
    if total > 30 then
        total = total - 4
    end
    return label .. separator .. total, total
end

local checksum = 0
for iteration = 1, 1000 do
    local _, value = calculate(iteration % 20)
    checksum = checksum + value
end
print("structural", checksum, calculate(5))
"""

STRUCTURAL_SCENARIOS = (
    TamperScenario("auto-low", "low", 431_001, "level-zero baseline"),
    TamperScenario("auto-normal", "normal", 431_002, "level-one baseline"),
    TamperScenario("auto-medium", "medium", 431_003, "level-two baseline"),
    *tuple(
        TamperScenario(f"auto-high-{seed}", "high", seed, "high auto-profile variance")
        for seed in range(431_010, 431_016)
    ),
    *tuple(
        TamperScenario(f"auto-very-high-{seed}", "very-high", seed, "very-high auto-profile variance")
        for seed in range(431_020, 431_026)
    ),
    *tuple(
        TamperScenario(f"classic-{seed}", "high", seed, "classic family", "classic") for seed in range(431_030, 431_032)
    ),
    *tuple(
        TamperScenario(f"balanced-{seed}", "high", seed, "balanced family", "balanced")
        for seed in range(431_040, 431_042)
    ),
    *tuple(
        TamperScenario(f"packed-{seed}", "high", seed, "packed family", "packed") for seed in range(431_050, 431_052)
    ),
)


def _rate(recovered: set[Any], expected: set[Any]) -> float | None:
    return len(recovered & expected) / len(expected) if expected else None


def _score(capture: CapturedVm) -> dict[str, Any]:
    analysis = analyze_structure(capture.source)
    profile = capture.require_profile()
    function = capture.function
    truth = validate_encoded_bytecode(function.code, capture.stored_opcodes, profile)
    truth_boundaries = {instruction.pc for instruction in truth}
    truth_instructions = [
        RecoveredInstruction(
            instruction.pc,
            capture.opcodes[instruction.opcode],
            instruction.opcode,
            instruction.operands,
        )
        for instruction in truth
    ]
    truth_blocks, truth_edges = _control_flow(truth_instructions)
    truth_fields = {field: profile.record_index(field) for field in profile.record_order}
    correct_fields = sum(analysis.record_fields.get(field) == index for field, index in truth_fields.items())
    used_opcodes = {instruction.opcode for instruction in truth}
    used_meanings_correct = sum(analysis.opcode_meanings.get(capture.opcodes[name]) == name for name in used_opcodes)
    all_meanings_correct = sum(analysis.opcode_meanings.get(capture.opcodes[name]) == name for name in ALL_INSTRUCTIONS)
    recovered_constants = set(enumerate(analysis.constants, 1))
    truth_constants = set(enumerate(function.program.constants, 1))
    scores = {
        "dispatcher": float(analysis.dispatcher == profile.dispatcher),
        "bootstrap": float(analysis.bootstrap == profile.bootstrap_shape),
        "packing": float(analysis.packed == profile.packed_bytecode),
        "record_layout": correct_fields / len(truth_fields),
        "constants": _rate(recovered_constants, truth_constants),
        "code_words": float(tuple(function.code) == analysis.code_words),
        "instruction_boundaries": _rate(set(analysis.instruction_boundaries), truth_boundaries),
        "instruction_boundaries_exact": float(set(analysis.instruction_boundaries) == truth_boundaries),
        "used_opcode_meanings": used_meanings_correct / len(used_opcodes),
        "all_handler_meanings": all_meanings_correct / len(ALL_INSTRUCTIONS),
        "basic_blocks": _rate(set(analysis.basic_blocks), set(truth_blocks)),
        "control_flow_edges": _rate(set(analysis.control_flow_edges), set(truth_edges)),
        "function_boundaries": min(analysis.wrapper_function_count, 1),
    }
    return {
        "scenario_id": capture.scenario.scenario_id,
        "config": capture.scenario.config,
        "vm_family": capture.scenario.vm_family,
        "seed": capture.scenario.seed,
        "purpose": capture.scenario.purpose,
        "profile": capture.result.profile if capture.result is not None else None,
        "source_sha256": capture.source_sha256,
        "source_bytes": len(capture.source.encode("utf-8")),
        "ground_truth": {
            "dispatcher": profile.dispatcher,
            "bootstrap": profile.bootstrap_shape,
            "packed": profile.packed_bytecode,
            "record_order": list(profile.record_order),
            "constants": len(function.program.constants),
            "code_words": len(function.code),
            "instructions": len(truth),
            "used_opcodes": len(used_opcodes),
            "basic_blocks": len(truth_blocks),
            "control_flow_edges": len(truth_edges),
            "functions": 1,
        },
        "recovered": asdict(analysis),
        "scores": scores,
    }


def _median(values: list[float]) -> float | None:
    return statistics.median(values) if values else None


def _aggregate(scenarios: list[dict[str, Any]]) -> dict[str, Any]:
    score_names = list(scenarios[0]["scores"]) if scenarios else []
    features = {}
    for name in score_names:
        values = [record["scores"][name] for record in scenarios if record["scores"][name] is not None]
        features[name] = {
            "mean": statistics.fmean(values) if values else None,
            "minimum": min(values) if values else None,
            "maximum": max(values) if values else None,
            "samples": len(values),
        }
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in scenarios:
        key = record["vm_family"] if record["vm_family"] != "auto" else f"auto-{record['config']}"
        grouped[key].append(record)
    groups = {}
    for name, records in sorted(grouped.items()):
        raw = {record["recovered"]["raw_fingerprint"] for record in records}
        canonical = {record["recovered"]["canonical_fingerprint"] for record in records}
        analysis_times = [record["recovered"]["analysis_ms"] for record in records]
        runtime_by_dialect: dict[str, list[float]] = defaultdict(list)
        for record in records:
            for dialect, runtime in record.get("runtime", {}).items():
                ratio = runtime.get("raw_runtime_ratio")
                if ratio is not None:
                    runtime_by_dialect[dialect].append(ratio)
        groups[name] = {
            "samples": len(records),
            "raw_representation_variants": len(raw),
            "canonical_variants": len(canonical),
            "normalized_collapse_rate": 1 - len(canonical) / len(raw) if raw else None,
            "median_analysis_ms": _median(analysis_times),
            "mean_output_bytes": statistics.fmean(record["source_bytes"] for record in records),
            "median_runtime_ratio": {
                dialect: _median(values) for dialect, values in sorted(runtime_by_dialect.items())
            },
        }
    return {
        "status": "pass"
        if scenarios and all(record["scores"]["instruction_boundaries_exact"] for record in scenarios)
        else "fail",
        "scenario_count": len(scenarios),
        "features": features,
        "groups": groups,
        "findings": {
            "normalization": (
                "Random names, affine opcode/operand encodings, record permutations, dispatcher shapes, "
                "and packed/table code were normalized using syntax-local patterns."
            ),
            "negligible_or_low_measured_resistance": [
                "identifier randomization against structural matching",
                "record-field permutation",
                "affine opcode and operand encodings",
                "packed varint representation once the decoder is present",
                "dispatcher-shape identification",
            ],
            "remaining_friction": [
                "unused/decoy handler semantic labels without execution evidence",
                "local and checksum record fields when integrity mode is off",
                "source-level checks can themselves be patched in fully client-shipped code",
            ],
        },
    }


def run_structural_benchmark(
    *,
    project_root: Path,
    lua51_runtime: Path | None,
    luau_runtime: Path | None,
    runtime_iterations: int = 3,
) -> dict[str, Any]:
    started = datetime.now(UTC)
    runtimes = {
        "lua51": runtime_metadata("lua51", lua51_runtime, "PUC Lua 5.1.5"),
        "luau": runtime_metadata("luau", luau_runtime, "Luau 0.733"),
    }
    records = []
    with tempfile.TemporaryDirectory(prefix="lurith-structure-") as temporary:
        root = Path(temporary)
        originals = {}
        for dialect, metadata in runtimes.items():
            if not metadata["available"]:
                originals[dialect] = None
                continue
            extension = ".luau" if dialect == "luau" else ".lua"
            original = root / f"original{extension}"
            original.write_text(STRUCTURAL_SOURCE, encoding="utf-8")
            control = run_samples(
                Path(metadata["path"]),
                original,
                expected_stdout="",
                iterations=1,
                warmups=0,
                timeout_seconds=10,
            )
            # Capture expected output directly; run_samples intentionally reports fail with an empty placeholder.
            expected = control["samples"][0]["stdout"]
            originals[dialect] = run_samples(
                Path(metadata["path"]),
                original,
                expected_stdout=expected,
                iterations=runtime_iterations,
                warmups=1,
                timeout_seconds=10,
            )

        for scenario in STRUCTURAL_SCENARIOS:
            capture = capture_vm(scenario, "lua51", STRUCTURAL_SOURCE)
            record = _score(capture)
            record["runtime"] = {}
            for dialect, metadata in runtimes.items():
                original = originals[dialect]
                if not metadata["available"] or original is None:
                    record["runtime"][dialect] = {"status": "unavailable", "raw_runtime_ratio": None}
                    continue
                extension = ".luau" if dialect == "luau" else ".lua"
                output = root / f"{scenario.scenario_id}{extension}"
                output.write_text(capture.source, encoding="utf-8")
                expected = original["expected_stdout"]
                generated = run_samples(
                    Path(metadata["path"]),
                    output,
                    expected_stdout=expected,
                    iterations=runtime_iterations,
                    warmups=1,
                    timeout_seconds=10,
                )
                original_median = original["duration_ms"]["median"]
                generated_median = generated["duration_ms"]["median"]
                record["runtime"][dialect] = {
                    "status": generated["status"],
                    "original_median_ms": original_median,
                    "generated_median_ms": generated_median,
                    "raw_runtime_ratio": generated_median / original_median,
                    "peak_rss_kib": generated["peak_rss_kib"],
                }
            records.append(record)
    finished = datetime.now(UTC)
    summary = _aggregate(records)
    return {
        "schema_version": 1,
        "suite": "structure",
        "release": __version__,
        "target": {
            "engine_fingerprint_sha256": engine_fingerprint(project_root),
            "source_sha256": hashlib.sha256(STRUCTURAL_SOURCE.encode()).hexdigest(),
            "source": STRUCTURAL_SOURCE,
            "note": (
                f"Engine version is {__version__}; results remain comparable with the immutable 4.2.2 "
                "structural baseline and include the completed hardening policy surface."
            ),
        },
        "run": {
            "started_at": started.isoformat(),
            "finished_at": finished.isoformat(),
            "elapsed_seconds": (finished - started).total_seconds(),
            "platform": platform.platform(),
            "runtime_iterations": runtime_iterations,
        },
        "runtimes": runtimes,
        "scenarios": records,
        "summary": summary,
    }


def canonical_structural_json(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2, sort_keys=True) + "\n"
