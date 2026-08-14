from __future__ import annotations

import hashlib
import json
import platform
import re
import tempfile
from collections import Counter, defaultdict
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from lurith import __version__
from lurith.syntax import analyze_syntax

from .runner import engine_fingerprint
from .runtime import execute, file_sha256, runtime_metadata
from .tamper_capture import (
    SCENARIOS,
    TAMPER_EXPECTED_STDOUT,
    CapturedVm,
    capture_vm,
)
from .tamper_mutations import MUTATIONS, MutationError

TAMPER_SCHEMA_VERSION = 1


def _normalized_execution(sample: dict[str, Any], script: Path) -> dict[str, Any]:
    stderr = str(sample.get("stderr", "")).replace(str(script), "<script>")
    stderr = stderr.replace(script.name, "<script>")
    # PUC Lua abbreviates long paths as "...suffix/file.lua"; remove that nondeterministic suffix too.
    stderr = re.sub(r"(?:\.\.\.)?[A-Za-z0-9_./-]*/<script>", "<script>", stderr)
    return {
        "status": sample.get("status"),
        "returncode": sample.get("returncode"),
        "stdout": sample.get("stdout", ""),
        "stderr": stderr,
    }


def _opaque_detector(
    capture: CapturedVm,
    stderr: str,
    expected_detector: str | None,
) -> tuple[str | None, str | None]:
    profile = capture.require_profile()
    labels = (
        "numeric-for step rejection",
        "call-arity rejection",
        "dispatcher invalid-opcode rejection",
        "integrity rejection",
    )
    matches = [index for index, token in enumerate(profile.error_tokens) if token in stderr]
    if len(matches) != 1:
        return None, None
    index = matches[0]
    detector = labels[index]
    if index == 3 and expected_detector is not None:
        detector = expected_detector
    return detector, labels[index]


def classify_mutation(
    capture: CapturedVm,
    execution: dict[str, Any],
    *,
    harmful: bool,
    expected_detector: str | None,
) -> dict[str, Any]:
    status = execution["status"]
    returncode = execution["returncode"]
    stdout = execution["stdout"]
    stderr = execution["stderr"]
    observed_detector, detector_family = _opaque_detector(capture, stderr, expected_detector)
    false_positive = False

    if status == "completed" and returncode == 0:
        outcome = "accepted unchanged" if stdout == TAMPER_EXPECTED_STDOUT and stderr == "" else "wrong result"
    elif status in {"spawn-error"}:
        outcome = "unrelated failure"
    elif status == "timeout" or (isinstance(returncode, int) and returncode < 0):
        outcome = "crash"
    elif observed_detector is not None:
        if harmful:
            outcome = "correctly detected/rejected"
        else:
            outcome = "unrelated failure"
            false_positive = True
    else:
        # A generic Lua exception is not evidence that an integrity mechanism identified tampering.
        outcome = "crash"

    return {
        "outcome": outcome,
        "observed_detector": observed_detector,
        "detector_family": detector_family,
        "detector_attribution_matches": (
            observed_detector == expected_detector if expected_detector is not None else observed_detector is None
        ),
        "false_positive": false_positive,
    }


def classify_mutation_for_tests(
    *,
    capture: CapturedVm,
    status: str,
    returncode: int | None,
    stdout: str,
    stderr: str,
    harmful: bool,
    expected_detector: str | None,
) -> dict[str, Any]:
    return classify_mutation(
        capture,
        {"status": status, "returncode": returncode, "stdout": stdout, "stderr": stderr},
        harmful=harmful,
        expected_detector=expected_detector,
    )


def _run_script(runtime: Path, script: Path, timeout: float = 5.0) -> dict[str, Any]:
    return _normalized_execution(execute(runtime, script, timeout), script)


def _scenario_record(capture: CapturedVm, deterministic: bool) -> dict[str, Any]:
    profile = capture.require_profile()
    function = capture.function
    return {
        "scenario_id": capture.scenario.scenario_id,
        "config": capture.scenario.config,
        "seed": capture.scenario.seed,
        "purpose": capture.scenario.purpose,
        "dialect": capture.dialect,
        "anti_tamper_mode": capture.anti_tamper_mode,
        "profile": capture.result.profile if capture.result is not None else None,
        "profile_details": asdict(profile),
        "source_sha256": capture.source_sha256,
        "source_bytes": len(capture.source.encode("utf-8")),
        "deterministic_generation": deterministic,
        "program": {
            "handle": function.handle,
            "guard_token": function.guard_token,
            "code_words": len(function.code),
            "constants": len(function.program.constants),
            "locals": function.program.local_count,
            "parameters": function.program.parameter_count,
            "sentinel_positions": [position for position, _ in function.sentinel_words],
            "constant_canary_indices": [index for index, _, _ in function.constant_canaries],
            "packed": profile.packed_bytecode,
            "bootstrap_expected_manifest": capture.expected_manifest,
        },
    }


def _empty_summary_record() -> dict[str, int]:
    return {
        "measured": 0,
        "harmful": 0,
        "benign": 0,
        "correctly detected/rejected": 0,
        "accepted unchanged": 0,
        "wrong result": 0,
        "crash": 0,
        "unrelated failure": 0,
        "false_positives": 0,
        "skipped": 0,
        "framework_errors": 0,
    }


def _aggregate(records: list[dict[str, Any]], scenarios: list[dict[str, Any]]) -> dict[str, Any]:
    total = _empty_summary_record()
    by_category: dict[str, dict[str, int]] = defaultdict(_empty_summary_record)
    by_config: dict[str, dict[str, int]] = defaultdict(_empty_summary_record)
    by_dialect: dict[str, dict[str, int]] = defaultdict(_empty_summary_record)
    detectors: Counter[str] = Counter()

    def apply(target: dict[str, int], record: dict[str, Any]) -> None:
        status = record["status"]
        if status == "skipped":
            target["skipped"] += 1
            return
        if status != "measured":
            target["framework_errors"] += 1
            return
        target["measured"] += 1
        target["harmful" if record["harmful"] else "benign"] += 1
        target[record["outcome"]] += 1
        target["false_positives"] += int(record["false_positive"])

    for record in records:
        apply(total, record)
        apply(by_category[record["category"]], record)
        apply(by_config[record["config"]], record)
        apply(by_dialect[record["dialect"]], record)
        if record.get("observed_detector"):
            detectors[record["observed_detector"]] += 1

    def with_rates(values: dict[str, int]) -> dict[str, Any]:
        output: dict[str, Any] = dict(values)
        harmful = values["harmful"]
        benign = values["benign"]
        output["harmful_detection_rate"] = values["correctly detected/rejected"] / harmful if harmful else None
        output["benign_false_positive_rate"] = values["false_positives"] / benign if benign else None
        return output

    weak = [
        {
            "scenario_id": record["scenario_id"],
            "dialect": record["dialect"],
            "config": record["config"],
            "mutation_id": record["mutation_id"],
            "category": record["category"],
            "outcome": record["outcome"],
            "anti_tamper_mode": record["anti_tamper_mode"],
            "target": record.get("target"),
        }
        for record in records
        if record["status"] == "measured" and record["harmful"] and record["outcome"] != "correctly detected/rejected"
    ]
    integrity_enabled_weak = [record for record in weak if record["anti_tamper_mode"] != "off"]
    attribution_mismatches = [
        {
            "scenario_id": record["scenario_id"],
            "dialect": record["dialect"],
            "mutation_id": record["mutation_id"],
            "expected": record.get("expected_detector"),
            "observed": record.get("observed_detector"),
        }
        for record in records
        if record["status"] == "measured"
        and record.get("expected_detector") is not None
        and not record.get("detector_attribution_matches")
    ]
    control_failures = [
        scenario["scenario_id"] + "/" + scenario["dialect"]
        for scenario in scenarios
        if scenario["control_execution"]["status"] != "completed"
        or scenario["control_execution"]["returncode"] != 0
        or scenario["control_execution"]["stdout"] != TAMPER_EXPECTED_STDOUT
        or scenario["control_execution"]["stderr"] != ""
    ]
    framework_errors = total["framework_errors"]
    deterministic_failures = [
        scenario["scenario_id"] + "/" + scenario["dialect"]
        for scenario in scenarios
        if not scenario["deterministic_generation"]
    ]
    status = (
        "pass"
        if not framework_errors and not control_failures and not deterministic_failures and not attribution_mismatches
        else "fail"
    )
    return {
        "status": status,
        "scenarios": len(scenarios),
        "mutation_records": len(records),
        "total": with_rates(total),
        "by_category": {key: with_rates(value) for key, value in sorted(by_category.items())},
        "by_config": {key: with_rates(value) for key, value in sorted(by_config.items())},
        "by_dialect": {key: with_rates(value) for key, value in sorted(by_dialect.items())},
        "detectors": dict(sorted(detectors.items())),
        "weak_boundaries": weak,
        "weak_boundary_count": len(weak),
        "integrity_enabled_weak_boundaries": integrity_enabled_weak,
        "integrity_enabled_weak_boundary_count": len(integrity_enabled_weak),
        "attribution_mismatches": attribution_mismatches,
        "control_failures": control_failures,
        "deterministic_generation_failures": deterministic_failures,
        "classification_rule": (
            "Only opaque generated rejection tokens count as correctly detected/rejected. "
            "Timeouts, signals, and generic Lua errors count as crashes, never detections."
        ),
    }


def tamper_harness_fingerprint(project_root: Path) -> str:
    files = [project_root / "tamper_benchmark.py"]
    files.extend((project_root / "benchmarks").glob("*.py"))
    digest = hashlib.sha256()
    for path in sorted(files):
        digest.update(path.relative_to(project_root).as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def run_tamper_benchmark(
    *,
    project_root: Path,
    lua51_runtime: Path | None,
    luau_runtime: Path | None,
    lua51_label: str | None,
    luau_label: str | None,
    require_baseline_engine: bool = True,
    scenarios: tuple[Any, ...] = SCENARIOS,
) -> dict[str, Any]:
    baseline_path = project_root / "benchmarks" / "baselines" / "4.2.2" / "benchmark.json"
    baseline_result = json.loads(baseline_path.read_text(encoding="utf-8"))
    expected_engine = baseline_result["baseline_identity"]["engine_fingerprint_sha256"]
    current_engine = engine_fingerprint(project_root)
    if require_baseline_engine and current_engine != expected_engine:
        raise RuntimeError(
            "tamper benchmark baseline mode requires the frozen 4.2.2 engine: "
            f"baseline engine {expected_engine}, current engine {current_engine}. "
            "Use candidate mode only when explicitly comparing a newer engine."
        )
    if require_baseline_engine and __version__ != "4.2.2":
        raise RuntimeError("tamper benchmark baseline can only target engine version 4.2.2")

    runtimes = {
        "lua51": runtime_metadata("lua51", lua51_runtime, lua51_label),
        "luau": runtime_metadata("luau", luau_runtime, luau_label),
    }
    started = datetime.now(UTC)
    scenario_records: list[dict[str, Any]] = []
    mutation_records: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="lurith-tamper-") as temporary:
        root = Path(temporary)
        for scenario in scenarios:
            for dialect in ("lua51", "luau"):
                capture = capture_vm(scenario, dialect)
                repeated = capture_vm(scenario, dialect)
                deterministic = (
                    capture.source_sha256 == repeated.source_sha256
                    and capture.record_source == repeated.record_source
                    and capture.result.profile == repeated.result.profile
                )
                scenario_record = _scenario_record(capture, deterministic)
                runtime_record = runtimes[dialect]
                extension = ".luau" if dialect == "luau" else ".lua"
                control_path = root / f"control-{scenario.scenario_id}-{dialect}{extension}"
                control_path.write_text(capture.source, encoding="utf-8")
                if runtime_record["available"]:
                    control_execution = _run_script(Path(runtime_record["path"]), control_path)
                else:
                    control_execution = {
                        "status": "unavailable",
                        "returncode": None,
                        "stdout": "",
                        "stderr": runtime_record["unavailable_reason"],
                    }
                scenario_record["control_execution"] = control_execution
                scenario_records.append(scenario_record)

                for spec in MUTATIONS:
                    base_record: dict[str, Any] = {
                        "scenario_id": scenario.scenario_id,
                        "dialect": dialect,
                        "config": scenario.config,
                        "seed": scenario.seed,
                        "anti_tamper_mode": capture.anti_tamper_mode,
                        "profile": capture.result.profile,
                        "mutation_id": spec.mutation_id,
                        "category": spec.category,
                        "protected_property": spec.protected_property,
                        "harmful": spec.harmful,
                    }
                    try:
                        application = spec.apply(capture)
                        repeated_application = spec.apply(capture)
                    except MutationError as exc:
                        base_record.update(
                            {
                                "status": "framework-error",
                                "reason": str(exc),
                                "outcome": "unrelated failure",
                                "false_positive": False,
                            }
                        )
                        mutation_records.append(base_record)
                        continue
                    if application is None or repeated_application is None:
                        base_record.update(
                            {
                                "status": "skipped",
                                "reason": "mutation is not applicable to this profile representation",
                                "outcome": None,
                                "false_positive": False,
                            }
                        )
                        mutation_records.append(base_record)
                        continue
                    mutated_hash = hashlib.sha256(application.source.encode("utf-8")).hexdigest()
                    repeated_hash = hashlib.sha256(repeated_application.source.encode("utf-8")).hexdigest()
                    deterministic_mutation = mutated_hash == repeated_hash
                    source_changed = mutated_hash != capture.source_sha256
                    syntax = analyze_syntax(application.source, dialect)
                    base_record.update(
                        {
                            "target": application.target,
                            "detail": application.detail,
                            "expected_detector": application.expected_detector,
                            "mutated_source_sha256": mutated_hash,
                            "deterministic_mutation": deterministic_mutation,
                            "source_changed": source_changed,
                            "syntax_valid": not syntax.has_errors,
                            "syntax_error": syntax.error_message,
                        }
                    )
                    if not deterministic_mutation or not source_changed or syntax.has_errors:
                        base_record.update(
                            {
                                "status": "framework-error",
                                "reason": (
                                    "mutation was nondeterministic"
                                    if not deterministic_mutation
                                    else "mutation did not change source"
                                    if not source_changed
                                    else syntax.error_message
                                ),
                                "outcome": "unrelated failure",
                                "false_positive": False,
                            }
                        )
                        mutation_records.append(base_record)
                        continue
                    if not runtime_record["available"]:
                        base_record.update(
                            {
                                "status": "unavailable",
                                "reason": runtime_record["unavailable_reason"],
                                "outcome": "unrelated failure",
                                "false_positive": False,
                            }
                        )
                        mutation_records.append(base_record)
                        continue
                    if (
                        control_execution["status"] != "completed"
                        or control_execution["returncode"] != 0
                        or control_execution["stdout"] != TAMPER_EXPECTED_STDOUT
                        or control_execution["stderr"] != ""
                    ):
                        base_record.update(
                            {
                                "status": "control-failure",
                                "reason": "unmodified generated output failed its control execution",
                                "outcome": "unrelated failure",
                                "false_positive": False,
                            }
                        )
                        mutation_records.append(base_record)
                        continue
                    script = root / f"mutated-{scenario.scenario_id}-{dialect}-{spec.mutation_id}{extension}"
                    script.write_text(application.source, encoding="utf-8")
                    execution = _run_script(Path(runtime_record["path"]), script)
                    classification = classify_mutation(
                        capture,
                        execution,
                        harmful=spec.harmful,
                        expected_detector=application.expected_detector,
                    )
                    base_record.update(
                        {
                            "status": "measured",
                            "reason": None,
                            "execution": execution,
                            **classification,
                        }
                    )
                    mutation_records.append(base_record)

    finished = datetime.now(UTC)
    summary = _aggregate(mutation_records, scenario_records)
    return {
        "schema_version": TAMPER_SCHEMA_VERSION,
        "suite": "tamper",
        "release": __version__,
        "target": {
            "baseline_result": baseline_path.relative_to(project_root).as_posix(),
            "baseline_result_sha256": file_sha256(baseline_path),
            "engine_fingerprint_sha256": current_engine,
            "baseline_engine_fingerprint_sha256": expected_engine,
            "engine_matches_baseline": current_engine == expected_engine,
            "tamper_harness_fingerprint_sha256": tamper_harness_fingerprint(project_root),
            "output_layer": "function VM output before outer native-flow/rename/literal/minify passes",
        },
        "run": {
            "started_at": started.isoformat(),
            "finished_at": finished.isoformat(),
            "elapsed_seconds": (finished - started).total_seconds(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "scenario_count": len(scenarios),
            "mutation_count": len(MUTATIONS),
            "expected_stdout": TAMPER_EXPECTED_STDOUT,
        },
        "runtimes": runtimes,
        "scenarios": scenario_records,
        "mutations": mutation_records,
        "summary": summary,
    }
