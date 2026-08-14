from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import time
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from constant_recovery import ConstantTarget, scan_constants
from lurith import Obfuscator, __version__

from .runner import engine_fingerprint
from .runtime import runtime_metadata
from .tamper_capture import TamperScenario, capture_vm

_LARGE_VALUE = "LARGE-" + "abcdefghijklmnopqrstuvwxyz0123456789" * 4
CONSTANT_SOURCE = f'''--@lurith-vm
local function reveal()
    local alpha = "constant-alpha"
    local repeated = "constant-alpha"
    local large = "{_LARGE_VALUE}"
    local escaped = "line\\nquote\\\"slash\\\\"
    local integer = 314159
    local decimal = 12345.6789012345
    local exponent = 6.02214076e23
    local largeInteger = 9007199254740991
    local hexadecimal = 0xC0FFEE
    local data = {{label = "constant-table", number = 271828}}
    local text = alpha .. repeated .. large .. escaped .. data.label
    local total = integer + decimal + exponent + largeInteger + hexadecimal + data.number
    return #text, total, data.label, data.number
end
print(reveal())
'''

TARGETS = (
    ConstantTarget("alpha", "string", '"constant-alpha"', "constant-alpha"),
    ConstantTarget("alpha-repeated", "repeated-string", '"constant-alpha"', "constant-alpha"),
    ConstantTarget("large", "large-string", f'"{_LARGE_VALUE}"', _LARGE_VALUE),
    ConstantTarget("escaped", "escaped-string", '"line\\nquote\\"slash\\\\"', 'line\nquote"slash\\'),
    ConstantTarget("integer", "integer", "314159", 314159.0),
    ConstantTarget("decimal", "float", "12345.6789012345", 12345.6789012345),
    ConstantTarget("exponent", "exponent", "6.02214076e23", 6.02214076e23),
    ConstantTarget("large-integer", "large-integer", "9007199254740991", 9007199254740991.0),
    ConstantTarget("hexadecimal", "hexadecimal", "0xC0FFEE", float(0xC0FFEE)),
    ConstantTarget("table-string", "table-string", '"constant-table"', "constant-table"),
    ConstantTarget("table-number", "table-number", "271828", 271828.0),
)

CONSTANT_SCENARIOS = (
    TamperScenario("medium-auto", "medium", 451001, "medium constants", "auto"),
    TamperScenario("high-inline", "high", 432005, "matched inline constants", "auto"),
    TamperScenario("high-staged", "high", 432005, "matched staged constants", "staged"),
    TamperScenario("very-high-auto", "very-high", 451004, "very-high constants", "auto"),
)


def _summary(records: list[dict[str, Any]]) -> dict[str, Any]:
    categories = sorted({target.category for target in TARGETS})
    by_category = {}
    for category in categories:
        scans = [scan for record in records for scan in record["final_scan"] if scan["category"] == category]
        by_category[category] = {
            "recovered": sum(scan["recovered"] for scan in scans),
            "targets": len(scans),
            "rate": sum(scan["recovered"] for scan in scans) / len(scans) if scans else None,
        }
    direct = [scan for record in records for scan in record["direct_vm_scan"]]
    final = [scan for record in records for scan in record["final_scan"]]
    runtime_failures = [
        f"{record['scenario_id']}/{dialect}"
        for record in records
        for dialect, execution in record["runtime"].items()
        if not execution["passed"]
    ]
    final_numeric = [
        scan
        for scan in final
        if scan["category"] not in {"string", "repeated-string", "large-string", "escaped-string", "table-string"}
    ]
    recovered_numeric = sum(scan["recovered"] for scan in final_numeric)
    finding = (
        "Final string plaintext is absent from straightforward literals, but finite numeric constants remain "
        "directly recoverable as numeric tokens."
        if recovered_numeric
        else "Straightforward final literals/tokens expose none of the fixed string or finite numeric targets."
    )
    return {
        "status": "pass" if not runtime_failures else "fail",
        "scenario_count": len(records),
        "target_count": len(TARGETS),
        "direct_vm_recovery_rate": sum(scan["recovered"] for scan in direct) / len(direct),
        "final_straightforward_recovery_rate": sum(scan["recovered"] for scan in final) / len(final),
        "by_category": by_category,
        "runtime_failures": runtime_failures,
        "finding": finding,
    }


def run_constant_benchmark(
    *,
    project_root: Path,
    lua51_runtime: Path,
    luau_runtime: Path,
) -> dict[str, Any]:
    runtimes = {
        "lua51": runtime_metadata("lua51", lua51_runtime, "PUC Lua 5.1.5"),
        "luau": runtime_metadata("luau", luau_runtime, "Luau 0.733"),
    }
    if not all(record["available"] for record in runtimes.values()):
        raise RuntimeError("Constant benchmark requires both Lua 5.1 and Luau")
    started = datetime.now(UTC)
    records = []
    with tempfile.TemporaryDirectory(prefix="lurith-constants-") as temporary:
        root = Path(temporary)
        expected = {}
        for dialect, runtime in runtimes.items():
            extension = ".luau" if dialect == "luau" else ".lua"
            original = root / f"original{extension}"
            original.write_text(CONSTANT_SOURCE, encoding="utf-8")
            completed = subprocess.run([runtime["path"], str(original)], capture_output=True, check=True)
            expected[dialect] = completed.stdout
        for scenario in CONSTANT_SCENARIOS:
            capture = capture_vm(scenario, "lua51", CONSTANT_SOURCE)
            direct_scan = scan_constants(capture.source, TARGETS)
            compile_started = time.perf_counter_ns()
            final = Obfuscator(
                scenario.config,
                "lua51",
                seed=scenario.seed,
                vm_family=scenario.vm_family,
            ).obfuscate(CONSTANT_SOURCE)
            compile_ms = (time.perf_counter_ns() - compile_started) / 1_000_000
            final_scan = scan_constants(final.source, TARGETS)
            runtime_results = {}
            for dialect, runtime in runtimes.items():
                extension = ".luau" if dialect == "luau" else ".lua"
                output = root / f"{scenario.scenario_id}{extension}"
                output.write_text(final.source, encoding="utf-8")
                completed = subprocess.run([runtime["path"], str(output)], capture_output=True)
                runtime_results[dialect] = {
                    "passed": completed.returncode == 0 and completed.stdout == expected[dialect],
                    "returncode": completed.returncode,
                    "stdout_matches": completed.stdout == expected[dialect],
                    "stderr": completed.stderr.decode("utf-8", "replace"),
                }
            records.append(
                {
                    "scenario_id": scenario.scenario_id,
                    "config": scenario.config,
                    "vm_family": scenario.vm_family,
                    "seed": scenario.seed,
                    "vm_profile": final.vm_profile,
                    "input_bytes": final.input_bytes,
                    "output_bytes": final.output_bytes,
                    "compile_ms": compile_ms,
                    "direct_vm_source_sha256": capture.source_sha256,
                    "final_source_sha256": hashlib.sha256(final.source.encode()).hexdigest(),
                    "direct_vm_scan": [asdict(scan) for scan in direct_scan],
                    "final_scan": [asdict(scan) for scan in final_scan],
                    "runtime": runtime_results,
                }
            )
    finished = datetime.now(UTC)
    return {
        "schema_version": 1,
        "suite": "constants",
        "release": __version__,
        "target": {
            "engine_fingerprint_sha256": engine_fingerprint(project_root),
            "source_sha256": hashlib.sha256(CONSTANT_SOURCE.encode()).hexdigest(),
            "targets": [asdict(target) for target in TARGETS],
        },
        "run": {
            "started_at": started.isoformat(),
            "finished_at": finished.isoformat(),
            "elapsed_seconds": (finished - started).total_seconds(),
        },
        "runtimes": runtimes,
        "scenarios": records,
        "summary": _summary(records),
    }


def compare_constant_results(baseline: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
    baseline_records = {record["scenario_id"]: record for record in baseline["scenarios"]}
    candidate_records = {record["scenario_id"]: record for record in candidate["scenarios"]}
    cells = []
    for scenario_id in sorted(set(baseline_records) | set(candidate_records)):
        before = baseline_records.get(scenario_id)
        after = candidate_records.get(scenario_id)
        if before is None or after is None:
            cells.append({"scenario_id": scenario_id, "status": "added" if before is None else "missing"})
            continue
        before_scans = {scan["target_id"]: scan for scan in before["final_scan"]}
        after_scans = {scan["target_id"]: scan for scan in after["final_scan"]}
        for target_id in sorted(set(before_scans) | set(after_scans)):
            old = before_scans.get(target_id)
            new = after_scans.get(target_id)
            cells.append(
                {
                    "scenario_id": scenario_id,
                    "target_id": target_id,
                    "category": (new or old)["category"],
                    "baseline_recovered": old["recovered"] if old else None,
                    "candidate_recovered": new["recovered"] if new else None,
                    "improved": bool(old and new and old["recovered"] and not new["recovered"]),
                    "regressed": bool(old and new and not old["recovered"] and new["recovered"]),
                }
            )
    return {
        "format": 1,
        "cells": cells,
        "improved_cells": sum(cell.get("improved", False) for cell in cells),
        "regressed_cells": sum(cell.get("regressed", False) for cell in cells),
        "baseline_rate": baseline["summary"]["final_straightforward_recovery_rate"],
        "candidate_rate": candidate["summary"]["final_straightforward_recovery_rate"],
    }


def constant_json(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2, sort_keys=True) + "\n"
