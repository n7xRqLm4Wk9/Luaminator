from __future__ import annotations

import contextlib
import hashlib
import os
import signal
import statistics
import subprocess
import time
from pathlib import Path
from typing import Any


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def runtime_metadata(dialect: str, runtime: Path | None, label: str | None) -> dict[str, Any]:
    if runtime is None:
        return {
            "available": False,
            "dialect": dialect,
            "label": label,
            "path": None,
            "sha256": None,
            "probe": None,
            "unavailable_reason": "no runtime path was provided",
        }
    resolved = runtime.expanduser().resolve()
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        return {
            "available": False,
            "dialect": dialect,
            "label": label,
            "path": str(resolved),
            "sha256": None,
            "probe": None,
            "unavailable_reason": "runtime path is missing or not executable",
        }
    probe_argument = "-v" if dialect == "lua51" else "-h"
    try:
        completed = subprocess.run(
            [str(resolved), probe_argument],
            capture_output=True,
            timeout=5,
            check=False,
        )
        probe = (completed.stdout + completed.stderr).decode("utf-8", "replace").strip().splitlines()
    except (OSError, subprocess.SubprocessError) as exc:
        probe = [f"probe failed: {type(exc).__name__}: {exc}"]
    return {
        "available": True,
        "dialect": dialect,
        "label": label or resolved.name,
        "path": str(resolved),
        "sha256": file_sha256(resolved),
        "probe": probe[:12],
        "unavailable_reason": None,
    }


def _linux_peak_rss_kib(pid: int, expected_executable: Path) -> int | None:
    status = Path(f"/proc/{pid}/status")
    executable = Path(f"/proc/{pid}/exe")
    try:
        if not executable.samefile(expected_executable):
            return None
        lines = status.read_text(encoding="utf-8").splitlines()
    except (FileNotFoundError, OSError):
        return None
    peak = 0
    for line in lines:
        if line.startswith(("VmHWM:", "VmRSS:")):
            fields = line.split()
            if len(fields) >= 2:
                with contextlib.suppress(ValueError):
                    peak = max(peak, int(fields[1]))
    # A handful of pages can be observed immediately after exec and before the runtime faults in.
    # Treat that pre-fault sample as unavailable instead of reporting a misleading tiny peak.
    return peak if peak >= 64 else None


def execute(runtime: Path, script: Path, timeout_seconds: float) -> dict[str, Any]:
    started_ns = time.perf_counter_ns()
    try:
        process = subprocess.Popen(
            [str(runtime), str(script)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        return {
            "status": "spawn-error",
            "duration_ms": (time.perf_counter_ns() - started_ns) / 1_000_000,
            "peak_rss_kib": None,
            "returncode": None,
            "stdout": "",
            "stderr": f"{type(exc).__name__}: {exc}",
        }

    deadline = time.monotonic() + timeout_seconds
    peak_rss = 0
    timed_out = False
    expected_executable = runtime.resolve()
    while process.poll() is None:
        measured = _linux_peak_rss_kib(process.pid, expected_executable)
        if measured is not None:
            peak_rss = max(peak_rss, measured)
        if time.monotonic() >= deadline:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                process.terminate()
            try:
                process.wait(timeout=0.25)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    process.kill()
            break
        time.sleep(0.0005)

    stdout, stderr = process.communicate()
    duration_ms = (time.perf_counter_ns() - started_ns) / 1_000_000
    return {
        "status": "timeout" if timed_out else "completed",
        "duration_ms": duration_ms,
        "peak_rss_kib": peak_rss or None,
        "returncode": process.returncode,
        "stdout": stdout.decode("utf-8", "replace"),
        "stderr": stderr.decode("utf-8", "replace"),
    }


def numeric_summary(values: list[float | int]) -> dict[str, float | int | list[float | int]] | None:
    if not values:
        return None
    numeric = [float(value) for value in values]
    return {
        "samples": values,
        "count": len(values),
        "min": min(values),
        "median": statistics.median(values),
        "mean": statistics.fmean(numeric),
        "max": max(values),
    }


def execution_summary(samples: list[dict[str, Any]]) -> dict[str, Any]:
    durations = [float(sample["duration_ms"]) for sample in samples]
    memory = [int(sample["peak_rss_kib"]) for sample in samples if sample["peak_rss_kib"] is not None]
    return {
        "samples": samples,
        "duration_ms": numeric_summary(durations),
        "peak_rss_kib": numeric_summary(memory),
    }


def compatible_execution(sample: dict[str, Any]) -> bool:
    return sample["status"] == "completed" and sample["returncode"] == 0 and sample["stderr"] == ""


def successful_execution(sample: dict[str, Any], expected_stdout: str) -> bool:
    return compatible_execution(sample) and sample["stdout"] == expected_stdout


def run_samples(
    runtime: Path,
    script: Path,
    expected_stdout: str,
    *,
    iterations: int,
    warmups: int,
    timeout_seconds: float,
) -> dict[str, Any]:
    warmup_results = [execute(runtime, script, timeout_seconds) for _ in range(warmups)]
    samples = [execute(runtime, script, timeout_seconds) for _ in range(iterations)]
    compatibility_passed = all(compatible_execution(sample) for sample in samples)
    correctness_passed = all(successful_execution(sample, expected_stdout) for sample in samples)
    return {
        # `status` remains an alias for exact correctness for compatibility with older tooling.
        "status": "pass" if correctness_passed else "fail",
        "runtime_status": "pass" if compatibility_passed else "fail",
        "correctness_status": "pass" if correctness_passed else "fail",
        "expected_stdout": expected_stdout,
        "warmup_statuses": [
            {
                "status": sample["status"],
                "returncode": sample["returncode"],
                "stdout_matches": sample["stdout"] == expected_stdout,
            }
            for sample in warmup_results
        ],
        **execution_summary(samples),
    }
