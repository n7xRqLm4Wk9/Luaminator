from __future__ import annotations

import hashlib
import json
import statistics
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from differential import LUA51_CASES, LUAU_CASES
from lurith import Obfuscator, __version__

from .runner import engine_fingerprint
from .runtime import execute, run_samples, runtime_metadata
from .structural_runner import STRUCTURAL_SOURCE, _score
from .tamper_capture import TamperScenario, capture_vm
from .tamper_runner import run_tamper_benchmark

STAGED_SEEDS = (432_005, 432_009)
STAGED_SCENARIOS = tuple(
    TamperScenario(f"staged-high-{seed}", "high", seed, "staged VM staged profile", "staged") for seed in STAGED_SEEDS
)
STAGED_TAMPER_SCENARIOS = (
    TamperScenario("staged-high-tamper", "high", 432_005, "staged VM staged high", "staged"),
    TamperScenario("staged-very-high-tamper", "very-high", 432_009, "staged VM staged very-high", "staged"),
)


def _median(record: dict[str, Any]) -> float:
    return float(record["duration_ms"]["median"])


def _performance(
    root: Path,
    runtimes: dict[str, dict[str, Any]],
    iterations: int,
) -> list[dict[str, Any]]:
    records = []
    expected_by_dialect = {}
    for dialect, runtime in runtimes.items():
        if not runtime["available"]:
            continue
        extension = ".luau" if dialect == "luau" else ".lua"
        original = root / f"staged-original{extension}"
        original.write_text(STRUCTURAL_SOURCE, encoding="utf-8")
        sample = execute(Path(runtime["path"]), original, 10)
        if sample["returncode"] != 0:
            raise RuntimeError(f"staged VM original workload failed under {dialect}: {sample['stderr']}")
        expected_by_dialect[dialect] = sample["stdout"]

    for seed in STAGED_SEEDS:
        auto = capture_vm(
            TamperScenario(f"auto-{seed}", "high", seed, "matched auto", "auto"),
            "lua51",
            STRUCTURAL_SOURCE,
        )
        staged = capture_vm(
            TamperScenario(f"staged-{seed}", "high", seed, "matched staged", "staged"),
            "lua51",
            STRUCTURAL_SOURCE,
        )
        for dialect, runtime in runtimes.items():
            if not runtime["available"]:
                continue
            extension = ".luau" if dialect == "luau" else ".lua"
            auto_path = root / f"auto-{seed}{extension}"
            staged_path = root / f"staged-{seed}{extension}"
            auto_path.write_text(auto.source, encoding="utf-8")
            staged_path.write_text(staged.source, encoding="utf-8")
            expected = expected_by_dialect[dialect]
            auto_run = run_samples(
                Path(runtime["path"]),
                auto_path,
                expected,
                iterations=iterations,
                warmups=1,
                timeout_seconds=20,
            )
            staged_run = run_samples(
                Path(runtime["path"]),
                staged_path,
                expected,
                iterations=iterations,
                warmups=1,
                timeout_seconds=20,
            )
            auto_ms = _median(auto_run)
            staged_ms = _median(staged_run)
            records.append(
                {
                    "seed": seed,
                    "dialect": dialect,
                    "auto_status": auto_run["status"],
                    "staged_status": staged_run["status"],
                    "auto_profile": auto.result.profile,
                    "staged_profile": staged.result.profile,
                    "auto_runtime_ms": auto_ms,
                    "staged_runtime_ms": staged_ms,
                    "runtime_delta_percent": (staged_ms / auto_ms - 1) * 100,
                    "auto_bytes": len(auto.source.encode()),
                    "staged_bytes": len(staged.source.encode()),
                    "output_delta_percent": (len(staged.source.encode()) / len(auto.source.encode()) - 1) * 100,
                }
            )
    return records


def _differential(root: Path, runtimes: dict[str, dict[str, Any]]) -> dict[str, Any]:
    checks = []
    cases_by_dialect = {"lua51": LUA51_CASES, "luau": LUAU_CASES}
    for dialect, cases in cases_by_dialect.items():
        runtime = runtimes[dialect]
        if not runtime["available"]:
            continue
        extension = ".luau" if dialect == "luau" else ".lua"
        for case_index, (name, source) in enumerate(cases.items()):
            original = root / f"diff-{dialect}-{name}-original{extension}"
            original.write_text(source, encoding="utf-8")
            expected = subprocess.run([runtime["path"], str(original)], capture_output=True, check=True).stdout
            for config_index, config in enumerate(("high", "very-high")):
                result = Obfuscator(
                    config,
                    dialect,
                    seed=440_000 + case_index * 10 + config_index,
                    vm_family="staged",
                ).obfuscate(source)
                output = root / f"diff-{dialect}-{name}-{config}{extension}"
                output.write_text(result.source, encoding="utf-8")
                actual = subprocess.run([runtime["path"], str(output)], capture_output=True)
                passed = actual.returncode == 0 and actual.stdout == expected and not actual.stderr
                checks.append(
                    {
                        "dialect": dialect,
                        "case": name,
                        "config": config,
                        "passed": passed,
                        "returncode": actual.returncode,
                        "stdout_matches": actual.stdout == expected,
                        "stderr": actual.stderr.decode("utf-8", "replace"),
                        "output_bytes": result.output_bytes,
                    }
                )
    return {
        "checks": checks,
        "passed": sum(record["passed"] for record in checks),
        "total": len(checks),
    }


def run_staged_benchmark(
    *,
    project_root: Path,
    lua51_runtime: Path,
    luau_runtime: Path,
    runtime_iterations: int = 5,
) -> dict[str, Any]:
    started = datetime.now(UTC)
    runtimes = {
        "lua51": runtime_metadata("lua51", lua51_runtime, "PUC Lua 5.1.5"),
        "luau": runtime_metadata("luau", luau_runtime, "Luau 0.733"),
    }
    if not all(record["available"] for record in runtimes.values()):
        raise RuntimeError("staged VM benchmark requires both Lua 5.1 and Luau runtimes")

    structural = []
    for scenario in STAGED_SCENARIOS:
        staged = capture_vm(scenario, "lua51", STRUCTURAL_SOURCE)
        staged_score = _score(staged)
        auto = capture_vm(
            TamperScenario(f"auto-{scenario.seed}", "high", scenario.seed, "matched auto", "auto"),
            "lua51",
            STRUCTURAL_SOURCE,
        )
        auto_score = _score(auto)
        structural.append(
            {
                "seed": scenario.seed,
                "auto": auto_score,
                "staged": staged_score,
                "used_opcode_recovery_delta_points": (
                    staged_score["scores"]["used_opcode_meanings"] - auto_score["scores"]["used_opcode_meanings"]
                )
                * 100,
                "all_handler_recovery_delta_points": (
                    staged_score["scores"]["all_handler_meanings"] - auto_score["scores"]["all_handler_meanings"]
                )
                * 100,
                "canonical_fingerprint_changed": (
                    staged_score["recovered"]["canonical_fingerprint"]
                    != auto_score["recovered"]["canonical_fingerprint"]
                ),
            }
        )

    with tempfile.TemporaryDirectory(prefix="lurith-staged-") as temporary:
        root = Path(temporary)
        performance = _performance(root, runtimes, runtime_iterations)
        differential = _differential(root, runtimes)

    tamper = run_tamper_benchmark(
        project_root=project_root,
        lua51_runtime=lua51_runtime,
        luau_runtime=luau_runtime,
        lua51_label="PUC Lua 5.1.5",
        luau_label="Luau 0.733",
        require_baseline_engine=False,
        scenarios=STAGED_TAMPER_SCENARIOS,
    )

    runtime_deltas = [record["runtime_delta_percent"] for record in performance]
    output_deltas = [record["output_delta_percent"] for record in performance]
    staged_used = [record["staged"]["scores"]["used_opcode_meanings"] for record in structural]
    staged_handlers = [record["staged"]["scores"]["all_handler_meanings"] for record in structural]
    all_correct = differential["passed"] == differential["total"] and all(
        record["staged_status"] == "pass" for record in performance
    )
    budget = {
        "limits": {
            "max_runtime_increase_percent": 35.0,
            "max_output_increase_percent": 15.0,
            "max_used_opcode_recovery": 0.75,
            "max_all_handler_recovery": 0.50,
            "required_differential_failures": 0,
            "required_benign_false_positives": 0,
        },
        "observed": {
            "max_runtime_increase_percent": max(runtime_deltas),
            "median_runtime_increase_percent": statistics.median(runtime_deltas),
            "max_output_increase_percent": max(output_deltas),
            "max_used_opcode_recovery": max(staged_used),
            "max_all_handler_recovery": max(staged_handlers),
            "differential_failures": differential["total"] - differential["passed"],
            "benign_false_positives": tamper["summary"]["total"]["false_positives"],
        },
    }
    budget["passed"] = (
        budget["observed"]["max_runtime_increase_percent"] <= budget["limits"]["max_runtime_increase_percent"]
        and budget["observed"]["max_output_increase_percent"] <= budget["limits"]["max_output_increase_percent"]
        and budget["observed"]["max_used_opcode_recovery"] <= budget["limits"]["max_used_opcode_recovery"]
        and budget["observed"]["max_all_handler_recovery"] <= budget["limits"]["max_all_handler_recovery"]
        and all_correct
        and tamper["summary"]["total"]["false_positives"] == 0
        and tamper["summary"]["status"] == "pass"
    )
    finished = datetime.now(UTC)
    return {
        "schema_version": 1,
        "suite": "staged",
        "release": __version__,
        "target": {
            "engine_fingerprint_sha256": engine_fingerprint(project_root),
            "family": "staged",
            "design": (
                "Two-state fetch/execute organization plus one grouped ALU helper for all binary opcodes; "
                "same IR, bytecode schema, records, and wrapper semantics."
            ),
            "source_sha256": hashlib.sha256(STRUCTURAL_SOURCE.encode()).hexdigest(),
        },
        "run": {
            "started_at": started.isoformat(),
            "finished_at": finished.isoformat(),
            "elapsed_seconds": (finished - started).total_seconds(),
            "runtime_iterations": runtime_iterations,
        },
        "runtimes": runtimes,
        "structural": structural,
        "performance": performance,
        "differential": differential,
        "tamper": tamper,
        "budget": budget,
        "status": "pass" if budget["passed"] else "fail",
    }


def staged_json(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2, sort_keys=True) + "\n"
