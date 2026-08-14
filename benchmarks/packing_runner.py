from __future__ import annotations

import contextlib
import json
import re
import statistics
import subprocess
import tempfile
import time
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch

import lurith.function_vm as function_vm_module
from lurith import Obfuscator, __version__
from structural_analyzer import analyze_structure

from .runner import engine_fingerprint
from .runtime import execute, runtime_metadata
from .tamper_capture import TamperScenario, capture_vm, runtime_names


def _source(call_function: bool = True) -> str:
    statements = "\n".join(f"    total = total + {index}" for index in range(1, 181))
    tail = """local before = os.clock()
local first = heavy(3)
local afterFirst = os.clock()
local checksum = 0
for iteration = 1, 40 do checksum = checksum + heavy(iteration % 11) end
local finished = os.clock()
print("packing", first, checksum, (afterFirst - before) * 1000, (finished - afterFirst) * 25)
"""
    if not call_function:
        tail = 'print("packing-unused")\n'
    return f"""--@lurith-vm
local function heavy(value)
    local total = value
{statements}
    return total
end
{tail}"""


PACKING_SOURCE = _source(True)
UNUSED_SOURCE = _source(False)
_TIMING_OUTPUT = re.compile(rb"packing\t([^\t]+)\t([^\t]+)\t([^\t]+)\t([^\r\n]+)")


@contextlib.contextmanager
def _packing_override(packed: bool):
    original = function_vm_module.create_vm_profile

    def create(rng: Any, level: int, family: str = "auto"):
        return replace(original(rng, level, family), packed_bytecode=packed)

    with patch.object(function_vm_module, "create_vm_profile", create):
        yield


def _capture(source: str, packed: bool, seed: int = 461001):
    with _packing_override(packed):
        return capture_vm(
            TamperScenario(f"{'packed' if packed else 'table'}-{seed}", "high", seed, "Packing benchmark", "auto"),
            "lua51",
            source,
        )


def _final(source: str, packed: bool, seed: int = 461001):
    with _packing_override(packed):
        started = time.perf_counter_ns()
        result = Obfuscator("high", "lua51", seed=seed).obfuscate(source)
        elapsed = (time.perf_counter_ns() - started) / 1_000_000
    return result, elapsed


def _timed_runs(runtime: Path, path: Path, iterations: int) -> dict[str, Any]:
    first = []
    repeated = []
    wall = []
    memory = []
    result_values = []
    errors = []
    for _ in range(iterations):
        sample = execute(runtime, path, 30)
        wall.append(sample["duration_ms"])
        if sample["peak_rss_kib"] is not None:
            memory.append(sample["peak_rss_kib"])
        match = _TIMING_OUTPUT.search(sample["stdout"].encode())
        if sample["returncode"] != 0 or match is None:
            errors.append(sample["stderr"] or "timing output missing")
            continue
        result_values.append((match.group(1).decode(), match.group(2).decode()))
        first.append(float(match.group(3)))
        repeated.append(float(match.group(4)))
    return {
        "status": "pass" if not errors and len(first) == iterations else "fail",
        "first_call_ms": {"samples": first, "median": statistics.median(first) if first else None},
        "repeated_call_ms": {"samples": repeated, "median": statistics.median(repeated) if repeated else None},
        "wall_ms": {"samples": wall, "median": statistics.median(wall)},
        "peak_rss_kib": {"samples": memory, "median": statistics.median(memory) if memory else None},
        "result_values": result_values,
        "errors": errors,
    }


def _instrument_decode_count(capture: Any) -> str:
    profile = capture.require_profile()
    names = runtime_names(capture)
    if not profile.packed_bytecode or names.decoder is None:
        return "__packing_decode_count=0\n" + capture.source + '\nprint("packing-decodes",__packing_decode_count)\n'
    anchor = f"{names.code}={names.decoder}({names.code});{names.program}[{profile.record_index('code')}]={names.code}"
    replacement = "__packing_decode_count=__packing_decode_count+1;" + anchor
    if capture.source.count(anchor) != 1:
        raise RuntimeError("unable to instrument packed decoder cache assignment")
    return (
        "__packing_decode_count=0\n"
        + capture.source.replace(anchor, replacement, 1)
        + '\nprint("packing-decodes",__packing_decode_count)\n'
    )


def _decode_count(runtime: Path, source: str, path: Path) -> int:
    path.write_text(source, encoding="utf-8")
    completed = subprocess.run([str(runtime), str(path)], capture_output=True, check=True)
    match = re.search(rb"packing-decodes\t(\d+)", completed.stdout)
    if match is None:
        raise RuntimeError("decode-count instrumentation did not report")
    return int(match.group(1))


def run_packing_benchmark(
    *,
    project_root: Path,
    lua51_runtime: Path,
    luau_runtime: Path,
    iterations: int = 5,
) -> dict[str, Any]:
    runtimes = {
        "lua51": runtime_metadata("lua51", lua51_runtime, "PUC Lua 5.1.5"),
        "luau": runtime_metadata("luau", luau_runtime, "Luau 0.733"),
    }
    if not all(record["available"] for record in runtimes.values()):
        raise RuntimeError("Packing benchmark requires both Lua 5.1 and Luau")
    started = datetime.now(UTC)
    variants = []
    with tempfile.TemporaryDirectory(prefix="lurith-packing-") as temporary:
        root = Path(temporary)
        for packed in (False, True):
            label = "packed" if packed else "table"
            capture = _capture(PACKING_SOURCE, packed)
            unused = _capture(UNUSED_SOURCE, packed)
            final, compile_ms = _final(PACKING_SOURCE, packed)
            structural = analyze_structure(capture.source)
            output = root / f"{label}.lua"
            output.write_text(final.source, encoding="utf-8")
            runtime_results = {
                dialect: _timed_runs(Path(metadata["path"]), output, iterations)
                for dialect, metadata in runtimes.items()
            }
            decode_counts = {}
            for dialect, metadata in runtimes.items():
                extension = ".luau" if dialect == "luau" else ".lua"
                decode_counts[dialect] = {
                    "called_41_times": _decode_count(
                        Path(metadata["path"]),
                        _instrument_decode_count(capture),
                        root / f"count-{label}{extension}",
                    ),
                    "never_called": _decode_count(
                        Path(metadata["path"]),
                        _instrument_decode_count(unused),
                        root / f"unused-{label}{extension}",
                    ),
                }
            variants.append(
                {
                    "representation": label,
                    "profile": capture.result.profile,
                    "direct_source_bytes": len(capture.source.encode()),
                    "final_output_bytes": final.output_bytes,
                    "packed_blob_bytes": len(
                        __import__("lurith.vm_packing", fromlist=["pack_words"]).pack_words(capture.function.code)
                    ),
                    "code_words": len(capture.function.code),
                    "compile_ms": compile_ms,
                    "runtime": runtime_results,
                    "decode_counts": decode_counts,
                    "structural": {
                        "packing_recovered": structural.packed,
                        "code_words_recovered": len(structural.code_words),
                        "instruction_boundaries_recovered": len(structural.instruction_boundaries),
                        "canonical_fingerprint": structural.canonical_fingerprint,
                    },
                    "cache_assignment_count": capture.source.count(
                        f"[{capture.require_profile().record_index('code')}]="
                    ),
                }
            )
    table, packed = variants
    comparisons = {
        "direct_source_delta_percent": (packed["direct_source_bytes"] / table["direct_source_bytes"] - 1) * 100,
        "final_output_delta_percent": (packed["final_output_bytes"] / table["final_output_bytes"] - 1) * 100,
        "compile_delta_percent": (packed["compile_ms"] / table["compile_ms"] - 1) * 100,
        "runtime": {},
        "structural_recovery_delta": (
            packed["structural"]["instruction_boundaries_recovered"]
            - table["structural"]["instruction_boundaries_recovered"]
        ),
    }
    for dialect in runtimes:
        table_run = table["runtime"][dialect]
        packed_run = packed["runtime"][dialect]
        comparisons["runtime"][dialect] = {
            "first_call_delta_percent": (
                packed_run["first_call_ms"]["median"] / table_run["first_call_ms"]["median"] - 1
            )
            * 100,
            "repeated_call_delta_percent": (
                packed_run["repeated_call_ms"]["median"] / table_run["repeated_call_ms"]["median"] - 1
            )
            * 100,
            "wall_delta_percent": (packed_run["wall_ms"]["median"] / table_run["wall_ms"]["median"] - 1) * 100,
            "memory_delta_percent": (packed_run["peak_rss_kib"]["median"] / table_run["peak_rss_kib"]["median"] - 1)
            * 100,
        }
    finished = datetime.now(UTC)
    status = (
        "pass"
        if all(runtime["status"] == "pass" for variant in variants for runtime in variant["runtime"].values())
        else "fail"
    )
    return {
        "schema_version": 1,
        "suite": "packing",
        "release": __version__,
        "target": {
            "engine_fingerprint_sha256": engine_fingerprint(project_root),
            "source_sha256": __import__("hashlib").sha256(PACKING_SOURCE.encode()).hexdigest(),
            "matched_profile_note": (
                "The benchmark patches only packed_bytecode on the same generated profile; dispatcher, encodings, "
                "integrity, opcodes, records, and source program remain matched."
            ),
        },
        "run": {
            "started_at": started.isoformat(),
            "finished_at": finished.isoformat(),
            "elapsed_seconds": (finished - started).total_seconds(),
            "iterations": iterations,
        },
        "runtimes": runtimes,
        "variants": variants,
        "comparison": comparisons,
        "status": status,
    }


def packing_json(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2, sort_keys=True) + "\n"
