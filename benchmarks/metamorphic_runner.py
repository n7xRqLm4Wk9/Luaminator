from __future__ import annotations

import hashlib
import json
import statistics
import subprocess
import tempfile
import time
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from lurith import Obfuscator, __version__

from .metamorphic_cases import CASES, corpus_fingerprint
from .runner import engine_fingerprint
from .runtime import runtime_metadata


@dataclass(frozen=True, slots=True)
class ProfileCase:
    profile_id: str
    config: str
    vm_family: str


PROFILES = (
    ProfileCase("low-auto", "low", "auto"),
    ProfileCase("normal-auto", "normal", "auto"),
    ProfileCase("medium-auto", "medium", "auto"),
    ProfileCase("medium-classic", "medium", "classic"),
    ProfileCase("medium-balanced", "medium", "balanced"),
    ProfileCase("high-auto", "high", "auto"),
    ProfileCase("high-classic", "high", "classic"),
    ProfileCase("high-balanced", "high", "balanced"),
    ProfileCase("high-packed", "high", "packed"),
    ProfileCase("high-staged", "high", "staged"),
    ProfileCase("very-high-auto", "very-high", "auto"),
    ProfileCase("very-high-classic", "very-high", "classic"),
    ProfileCase("very-high-balanced", "very-high", "balanced"),
    ProfileCase("very-high-packed", "very-high", "packed"),
    ProfileCase("very-high-staged", "very-high", "staged"),
)


def _execute(runtime: str, path: Path) -> dict[str, Any]:
    try:
        completed = subprocess.run([runtime, str(path)], capture_output=True, timeout=10)
        return {
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
            "timeout": False,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "returncode": None,
            "stdout": exc.stdout or b"",
            "stderr": exc.stderr or b"",
            "timeout": True,
        }


def _safe_text(value: bytes) -> str:
    return value.decode("utf-8", "backslashreplace")


def _aggregate(records: list[dict[str, Any]], originals: list[dict[str, Any]]) -> dict[str, Any]:
    by_profile: dict[str, dict[str, Any]] = {}
    for profile in PROFILES:
        selected = [record for record in records if record["profile_id"] == profile.profile_id]
        by_profile[profile.profile_id] = {
            "checks": len(selected),
            "passed": sum(record["passed"] for record in selected),
            "failed": sum(not record["passed"] for record in selected),
            "transformation_failures": sum(record["transformation_status"] != "pass" for record in selected),
            "mean_expansion": statistics.fmean(
                record["output_bytes"] / record["input_bytes"]
                for record in selected
                if record["output_bytes"] is not None
            ),
        }
    by_category: dict[str, dict[str, int]] = defaultdict(lambda: {"checks": 0, "passed": 0, "failed": 0})
    categories_by_case = {case.case_id: case.categories for case in CASES}
    for record in records:
        for category in categories_by_case[record["case_id"]]:
            by_category[category]["checks"] += 1
            by_category[category]["passed"] += int(record["passed"])
            by_category[category]["failed"] += int(not record["passed"])
    original_failures = [record for record in originals if not record["equivalent"]]
    failures = [record for record in records if not record["passed"]]
    return {
        "status": "pass" if not failures and not original_failures else "fail",
        "profiles": len(PROFILES),
        "cases": len(CASES),
        "original_variant_groups": len(originals),
        "original_equivalence_failures": len(original_failures),
        "checks": len(records),
        "passed": sum(record["passed"] for record in records),
        "failed": len(failures),
        "transformation_failures": sum(record["transformation_status"] != "pass" for record in records),
        "by_profile": by_profile,
        "by_category": dict(sorted(by_category.items())),
        "regression_cases": [
            {
                "case_id": record["case_id"],
                "dialect": record["dialect"],
                "variant": record["variant"],
                "profile_id": record["profile_id"],
                "failure": record["failure"],
                "source_sha256": record["source_sha256"],
            }
            for record in failures
        ],
        "policy": "Every discovered semantic failure must remain as a fixed corpus case before correction.",
    }


def run_metamorphic_benchmark(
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
        raise RuntimeError("Metamorphic benchmark requires both Lua 5.1 and Luau")
    started = datetime.now(UTC)
    originals = []
    records = []
    with tempfile.TemporaryDirectory(prefix="lurith-metamorphic-") as temporary:
        root = Path(temporary)
        for case_index, case in enumerate(CASES):
            for dialect in case.dialects:
                runtime = runtimes[dialect]["path"]
                extension = ".luau" if dialect == "luau" else ".lua"
                original_results = []
                for variant_index, source in enumerate(case.variants):
                    path = root / f"original-{case.case_id}-{dialect}-{variant_index}{extension}"
                    path.write_text(source, encoding="utf-8")
                    original_results.append(_execute(runtime, path))
                first = original_results[0]
                equivalent = all(
                    result["returncode"] == 0
                    and result["stdout"] == first["stdout"]
                    and result["stderr"] == first["stderr"] == b""
                    for result in original_results
                )
                originals.append(
                    {
                        "case_id": case.case_id,
                        "dialect": dialect,
                        "equivalent": equivalent,
                        "stdout": _safe_text(first["stdout"]),
                        "variants": [
                            {
                                "returncode": result["returncode"],
                                "stdout": _safe_text(result["stdout"]),
                                "stderr": _safe_text(result["stderr"]),
                                "timeout": result["timeout"],
                            }
                            for result in original_results
                        ],
                    }
                )
                for variant_index, source in enumerate(case.variants):
                    for profile_index, profile in enumerate(PROFILES):
                        source_hash = hashlib.sha256(source.encode()).hexdigest()
                        record: dict[str, Any] = {
                            "case_id": case.case_id,
                            "dialect": dialect,
                            "variant": variant_index,
                            "profile_id": profile.profile_id,
                            "config": profile.config,
                            "vm_family": profile.vm_family,
                            "source_sha256": source_hash,
                            "input_bytes": len(source.encode()),
                            "output_bytes": None,
                            "compile_ms": None,
                            "transformation_status": "fail",
                            "passed": False,
                            "failure": None,
                        }
                        try:
                            compile_started = time.perf_counter_ns()
                            result = Obfuscator(
                                profile.config,
                                dialect,
                                seed=470_000 + case_index * 1000 + variant_index * 100 + profile_index,
                                vm_family=profile.vm_family,
                            ).obfuscate(source)
                            record["compile_ms"] = (time.perf_counter_ns() - compile_started) / 1_000_000
                            record["output_bytes"] = result.output_bytes
                            record["transformation_status"] = "pass"
                            output = root / (
                                f"generated-{case.case_id}-{dialect}-{variant_index}-{profile.profile_id}{extension}"
                            )
                            output.write_text(result.source, encoding="utf-8")
                            execution = _execute(runtime, output)
                            passed = (
                                equivalent
                                and execution["returncode"] == 0
                                and execution["stdout"] == first["stdout"]
                                and execution["stderr"] == b""
                            )
                            record["passed"] = passed
                            if not passed:
                                record["failure"] = {
                                    "type": "runtime-mismatch",
                                    "returncode": execution["returncode"],
                                    "expected_stdout": _safe_text(first["stdout"]),
                                    "actual_stdout": _safe_text(execution["stdout"]),
                                    "stderr": _safe_text(execution["stderr"]),
                                    "timeout": execution["timeout"],
                                }
                        except Exception as exc:  # Record every cell; never hide a profile failure.
                            record["failure"] = {
                                "type": "transformation-error",
                                "error_type": type(exc).__name__,
                                "message": str(exc),
                            }
                        records.append(record)
    finished = datetime.now(UTC)
    return {
        "schema_version": 1,
        "suite": "metamorphic",
        "release": __version__,
        "target": {
            "engine_fingerprint_sha256": engine_fingerprint(project_root),
            "corpus_fingerprint_sha256": corpus_fingerprint(),
            "profiles": [
                {"profile_id": profile.profile_id, "config": profile.config, "vm_family": profile.vm_family}
                for profile in PROFILES
            ],
        },
        "run": {
            "started_at": started.isoformat(),
            "finished_at": finished.isoformat(),
            "elapsed_seconds": (finished - started).total_seconds(),
        },
        "runtimes": runtimes,
        "originals": originals,
        "records": records,
        "summary": _aggregate(records, originals),
    }


def metamorphic_json(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2, sort_keys=True) + "\n"
