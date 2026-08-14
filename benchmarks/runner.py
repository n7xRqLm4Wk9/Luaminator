from __future__ import annotations

import hashlib
import importlib.metadata
import json
import platform
import re
import sys
import tempfile
import time
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from audit_output import audit_source
from lurith import CONFIGS, Obfuscator, __version__
from lurith.syntax import analyze_syntax, grammar_directory

from .corpus import Corpus, CorpusCase
from .runtime import execute, file_sha256, numeric_summary, run_samples, runtime_metadata

SCHEMA_VERSION = 1
BASE_SEED = 421_000
_ENGINE_FILES = (
    "pyproject.toml",
    "requirements.txt",
)
_WRAPPER_CALL_RE = re.compile(
    r"\b(?P<name>[A-Za-z_][A-Za-z0-9_]*)\("
    r"(?P<handle>[^,\r\n]+),(?P<guard>[^,\r\n]+),"
    r"\{[^{}\r\n]*\},\{\},\{\},\{\},"
)
_WATERMARK_LINE_RE = re.compile(r"^-- \[Obfuscated using Lurith [^\r\n]+\][ \t]*(?:\r?\n|$)", re.MULTILINE)


def stable_seed(case_id: str, dialect: str, config: str, base_seed: int = BASE_SEED) -> int:
    material = f"{base_seed}:{case_id}:{dialect}:{config}".encode()
    return base_seed + int(hashlib.sha256(material).hexdigest()[:8], 16)


def _files_fingerprint(project_root: Path, files: list[Path]) -> str:
    digest = hashlib.sha256()
    for path in sorted(files):
        relative = path.relative_to(project_root).as_posix()
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def engine_fingerprint(project_root: Path) -> str:
    files = [project_root / relative for relative in _ENGINE_FILES]
    files.extend((project_root / "lurith").glob("*.py"))
    return _files_fingerprint(project_root, files)


def harness_fingerprint(project_root: Path) -> str:
    files = [project_root / "audit_output.py", project_root / "benchmark_suite.py"]
    files.extend((project_root / "benchmarks").glob("*.py"))
    return _files_fingerprint(project_root, files)


def dependency_versions() -> dict[str, str | None]:
    versions: dict[str, str | None] = {}
    for distribution in ("tree-sitter", "tree-sitter-language-pack"):
        try:
            versions[distribution] = importlib.metadata.version(distribution)
        except importlib.metadata.PackageNotFoundError:
            versions[distribution] = None
    return versions


def parser_identity() -> dict[str, Any]:
    directory = grammar_directory()
    manifest = directory / "lurith-grammars.json"
    records: dict[str, Any] = {
        "directory": str(directory),
        "manifest_sha256": file_sha256(manifest) if manifest.is_file() else None,
        "grammars": {},
    }
    if manifest.is_file():
        try:
            content = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            content = {}
        for record in content.get("grammars", []) if isinstance(content, dict) else []:
            if not isinstance(record, dict) or not isinstance(record.get("name"), str):
                continue
            path = directory / str(record.get("filename", ""))
            records["grammars"][record["name"]] = {
                "filename": path.name,
                "sha256": file_sha256(path) if path.is_file() else None,
                "size": path.stat().st_size if path.is_file() else None,
            }
    return records


def _transform_source(
    source: str,
    case: CorpusCase,
    dialect: str,
    config: str,
    iterations: int,
) -> tuple[dict[str, Any], str | None]:
    seed = stable_seed(case.case_id, dialect, config)
    durations: list[float] = []
    output_hashes: list[str] = []
    result = None
    try:
        for _ in range(iterations):
            started_ns = time.perf_counter_ns()
            current = Obfuscator(config, dialect, seed=seed).obfuscate(source)
            durations.append((time.perf_counter_ns() - started_ns) / 1_000_000)
            current_hash = hashlib.sha256(current.source.encode("utf-8")).hexdigest()
            output_hashes.append(current_hash)
            if result is None:
                result = current
        if len(set(output_hashes)) != 1:
            raise RuntimeError("same source/config/seed did not produce deterministic output")
    except Exception as exc:  # The benchmark must record transformation failures instead of failing fast.
        return (
            {
                "status": "fail",
                "seed": seed,
                "duration_ms": numeric_summary(durations),
                "error_type": type(exc).__name__,
                "error": str(exc),
            },
            None,
        )

    assert result is not None
    result_record = asdict(result)
    generated_source = result_record.pop("source")
    report = audit_source(generated_source)
    audit_record = asdict(report)
    audit_record["failed"] = report.failed
    return (
        {
            "status": "pass",
            "seed": seed,
            "duration_ms": numeric_summary(durations),
            "deterministic": True,
            "output_sha256": output_hashes[0],
            "metrics": result_record,
            "audit": audit_record,
            "error_type": None,
            "error": None,
        },
        generated_source,
    )


def _median(record: dict[str, Any], section: str = "duration_ms") -> float | None:
    value = record.get(section)
    if not isinstance(value, dict):
        return None
    median = value.get("median")
    return float(median) if isinstance(median, (int, float)) else None


def _overhead(
    startup: dict[str, Any],
    original: dict[str, Any],
    generated: dict[str, Any],
) -> dict[str, float | None]:
    startup_ms = _median(startup)
    original_ms = _median(original)
    generated_ms = _median(generated)
    raw_ratio = None
    adjusted_original = None
    adjusted_generated = None
    adjusted_ratio = None
    if original_ms is not None and original_ms > 0 and generated_ms is not None:
        raw_ratio = generated_ms / original_ms
    if startup_ms is not None and original_ms is not None and generated_ms is not None:
        adjusted_original = max(0.0, original_ms - startup_ms)
        adjusted_generated = max(0.0, generated_ms - startup_ms)
        # Ratios below this resolution are too dominated by process/timer noise to be meaningful.
        if adjusted_original >= 0.05:
            adjusted_ratio = adjusted_generated / adjusted_original
    return {
        "raw_runtime_ratio": raw_ratio,
        "startup_adjusted_original_ms": adjusted_original,
        "startup_adjusted_generated_ms": adjusted_generated,
        "startup_adjusted_runtime_ratio": adjusted_ratio,
    }


def _memory_overhead(original: dict[str, Any], generated: dict[str, Any]) -> dict[str, float | None]:
    original_kib = _median(original, "peak_rss_kib")
    generated_kib = _median(generated, "peak_rss_kib")
    ratio = generated_kib / original_kib if original_kib and generated_kib is not None else None
    return {
        "original_peak_rss_kib": original_kib,
        "generated_peak_rss_kib": generated_kib,
        "peak_rss_ratio": ratio,
    }


def _unavailable_execution(reason: str) -> dict[str, Any]:
    return {
        "status": "unavailable",
        "runtime_status": "unavailable",
        "correctness_status": "unavailable",
        "reason": reason,
        "expected_stdout": None,
        "warmup_statuses": [],
        "samples": [],
        "duration_ms": None,
        "peak_rss_kib": None,
    }


def _classify_tamper(
    sample: dict[str, Any],
    expected_stdout: str,
    *,
    harmful: bool,
    expected_detector: str | None,
) -> tuple[str, str | None]:
    completed = sample.get("status") == "completed"
    returncode = sample.get("returncode")
    stdout = sample.get("stdout")
    stderr = sample.get("stderr")
    if completed and returncode == 0:
        if stdout == expected_stdout and stderr == "":
            return "accepted unchanged", None
        return "wrong result", None
    if not completed or (isinstance(returncode, int) and returncode < 0) or not stderr:
        return "crash", None
    if harmful and expected_detector is not None and stdout == "":
        return "correctly detected/rejected", expected_detector
    return "unrelated failure", None


def classify_tamper_for_tests(
    sample: dict[str, Any],
    expected_stdout: str,
    *,
    harmful: bool,
    detector_enabled: bool,
) -> str:
    detector = "wrapper/program guard binding" if detector_enabled else None
    return _classify_tamper(
        sample,
        expected_stdout,
        harmful=harmful,
        expected_detector=detector,
    )[0]


def _benign_noop_mutation(source: str, seed: int) -> tuple[str | None, str | None]:
    match = _WATERMARK_LINE_RE.search(source)
    if match is None:
        return None, "watermark line was not found"
    name = f"__lurith_smoke_noop_{seed}"
    insertion = f"do local {name}=0 end\n"
    return source[: match.end()] + insertion + source[match.end() :], None


def _guard_mutation(source: str) -> tuple[str | None, str | None]:
    matches = list(_WRAPPER_CALL_RE.finditer(source))
    if len(matches) != 1:
        return None, f"expected one seven-argument VM wrapper call, found {len(matches)}"
    match = matches[0]
    guard_start, guard_end = match.span("guard")
    guard = source[guard_start:guard_end]
    return source[:guard_start] + f"(({guard})+1)" + source[guard_end:], None


def _run_tamper_probes(
    *,
    corpus: Corpus,
    generated: dict[tuple[str, str], tuple[str, dict[str, Any]]],
    runtime_records: dict[str, dict[str, Any]],
    temporary_root: Path,
) -> list[dict[str, Any]]:
    case = corpus.by_id(corpus.tamper_case)
    expected_by_dialect = {dialect: case.expected_for(dialect) for dialect in case.dialects}
    probes: list[dict[str, Any]] = []
    mutations = (
        ("benign-noop", False, _benign_noop_mutation),
        ("wrapper-guard-plus-one", True, _guard_mutation),
    )
    for dialect in case.dialects:
        runtime_record = runtime_records[dialect]
        for config in CONFIGS:
            key = (dialect, config)
            source_and_transform = generated.get(key)
            if source_and_transform is None:
                for mutation_id, harmful, _ in mutations:
                    probes.append(
                        {
                            "case_id": case.case_id,
                            "dialect": dialect,
                            "config": config,
                            "mutation": mutation_id,
                            "harmful": harmful,
                            "status": "unavailable",
                            "classification": "unrelated failure",
                            "reason": "the source transformation failed",
                            "expected_detector": None,
                            "observed_detector": None,
                            "execution": None,
                        }
                    )
                continue
            source, transform = source_and_transform
            anti_tamper_mode = transform["metrics"]["anti_tamper_mode"]
            for mutation_id, harmful, mutator in mutations:
                if mutation_id == "benign-noop":
                    mutated, error = mutator(source, int(transform["seed"]))
                else:
                    mutated, error = mutator(source)
                expected_detector = "wrapper/program guard binding" if harmful and anti_tamper_mode != "off" else None
                record: dict[str, Any] = {
                    "case_id": case.case_id,
                    "dialect": dialect,
                    "config": config,
                    "mutation": mutation_id,
                    "harmful": harmful,
                    "anti_tamper_mode": anti_tamper_mode,
                    "expected_detector": expected_detector,
                    "observed_detector": None,
                }
                if error is not None or mutated is None:
                    record.update(
                        {
                            "status": "mutation-error",
                            "classification": "unrelated failure",
                            "reason": error,
                            "syntax_valid": None,
                            "execution": None,
                        }
                    )
                    probes.append(record)
                    continue
                syntax = analyze_syntax(mutated, dialect)
                record["syntax_valid"] = not syntax.has_errors
                if syntax.has_errors:
                    record.update(
                        {
                            "status": "mutation-error",
                            "classification": "unrelated failure",
                            "reason": syntax.error_message,
                            "execution": None,
                        }
                    )
                    probes.append(record)
                    continue
                if not runtime_record["available"]:
                    record.update(
                        {
                            "status": "unavailable",
                            "classification": "unrelated failure",
                            "reason": runtime_record["unavailable_reason"],
                            "execution": None,
                        }
                    )
                    probes.append(record)
                    continue
                extension = ".luau" if dialect == "luau" else ".lua"
                output = temporary_root / f"tamper-{dialect}-{config}-{mutation_id}{extension}"
                output.write_text(mutated, encoding="utf-8")
                sample = execute(Path(runtime_record["path"]), output, case.timeout_seconds)
                classification, observed = _classify_tamper(
                    sample,
                    expected_by_dialect[dialect],
                    harmful=harmful,
                    expected_detector=expected_detector,
                )
                record.update(
                    {
                        "status": "measured",
                        "classification": classification,
                        "reason": None,
                        "observed_detector": observed,
                        "execution": sample,
                    }
                )
                probes.append(record)
    return probes


def _summarize(case_runs: list[dict[str, Any]], tamper_probes: list[dict[str, Any]]) -> dict[str, Any]:
    variants = [variant for case in case_runs for variant in case["variants"]]
    transformations_passed = sum(variant["transformation"]["status"] == "pass" for variant in variants)
    compatibility_passed = sum(variant["compatibility"] == "pass" for variant in variants)
    compatibility_failed = sum(variant["compatibility"] == "fail" for variant in variants)
    compatibility_unavailable = sum(variant["compatibility"] == "unavailable" for variant in variants)
    correctness_passed = sum(variant["correctness"] == "pass" for variant in variants)
    correctness_failed = sum(variant["correctness"] == "fail" for variant in variants)
    correctness_unavailable = sum(variant["correctness"] == "unavailable" for variant in variants)
    original_failures = sum(case["original_execution"]["status"] == "fail" for case in case_runs)
    original_unavailable = sum(case["original_execution"]["status"] == "unavailable" for case in case_runs)
    audit_failures = sum(bool(variant["transformation"].get("audit", {}).get("failed")) for variant in variants)
    harmful = [probe for probe in tamper_probes if probe["harmful"] and probe["status"] == "measured"]
    enabled_harmful = [probe for probe in harmful if probe["expected_detector"] is not None]
    detected = [probe for probe in harmful if probe["classification"] == "correctly detected/rejected"]
    enabled_detected = [probe for probe in enabled_harmful if probe["classification"] == "correctly detected/rejected"]
    benign = [probe for probe in tamper_probes if not probe["harmful"] and probe["status"] == "measured"]
    benign_false_positives = [probe for probe in benign if probe["classification"] != "accepted unchanged"]
    if transformations_passed != len(variants) or compatibility_failed or correctness_failed or original_failures:
        status = "fail"
    elif compatibility_unavailable or correctness_unavailable or original_unavailable:
        status = "incomplete"
    else:
        status = "pass"
    by_dialect: dict[str, dict[str, int]] = {}
    for dialect in ("lua51", "luau"):
        cells = [variant for variant in variants if variant["dialect"] == dialect]
        by_dialect[dialect] = {
            "cells": len(cells),
            "transformation_passed": sum(v["transformation"]["status"] == "pass" for v in cells),
            "compatibility_passed": sum(v["compatibility"] == "pass" for v in cells),
            "compatibility_failed": sum(v["compatibility"] == "fail" for v in cells),
            "compatibility_unavailable": sum(v["compatibility"] == "unavailable" for v in cells),
            "correctness_passed": sum(v["correctness"] == "pass" for v in cells),
            "correctness_failed": sum(v["correctness"] == "fail" for v in cells),
            "correctness_unavailable": sum(v["correctness"] == "unavailable" for v in cells),
        }
    return {
        "status": status,
        "case_dialect_runs": len(case_runs),
        "variant_cells": len(variants),
        "transformations_passed": transformations_passed,
        "transformations_failed": len(variants) - transformations_passed,
        "transformation_success_rate": transformations_passed / len(variants) if variants else None,
        "compatibility_passed": compatibility_passed,
        "compatibility_failed": compatibility_failed,
        "compatibility_unavailable": compatibility_unavailable,
        "compatibility_success_rate": (
            compatibility_passed / (compatibility_passed + compatibility_failed)
            if compatibility_passed + compatibility_failed
            else None
        ),
        "correctness_passed": correctness_passed,
        "correctness_failed": correctness_failed,
        "correctness_unavailable": correctness_unavailable,
        "correctness_success_rate": (
            correctness_passed / (correctness_passed + correctness_failed)
            if correctness_passed + correctness_failed
            else None
        ),
        "original_failures": original_failures,
        "original_unavailable": original_unavailable,
        "audit_cells_with_stable_fingerprints": audit_failures,
        "by_dialect": by_dialect,
        "tamper": {
            "measured_harmful_probes": len(harmful),
            "detected_harmful_probes": len(detected),
            "all_profile_detection_rate": len(detected) / len(harmful) if harmful else None,
            "integrity_enabled_probes": len(enabled_harmful),
            "integrity_enabled_detections": len(enabled_detected),
            "integrity_enabled_detection_rate": (
                len(enabled_detected) / len(enabled_harmful) if enabled_harmful else None
            ),
            "measured_benign_probes": len(benign),
            "benign_false_positives": len(benign_false_positives),
            "benign_false_positive_rate": len(benign_false_positives) / len(benign) if benign else None,
            "limitations": (
                "The main benchmark uses one targeted guard mutation and one benign control per profile/runtime. "
                "This is a smoke check, not the full adversarial tamper benchmark."
            ),
        },
    }


def run_benchmark(
    *,
    project_root: Path,
    corpus: Corpus,
    lua51_runtime: Path | None,
    luau_runtime: Path | None,
    lua51_label: str | None,
    luau_label: str | None,
    configs: tuple[str, ...],
    transform_iterations: int,
    runtime_iterations: int,
    warmups: int,
    include_tamper: bool,
) -> dict[str, Any]:
    unknown = [config for config in configs if config not in CONFIGS]
    if unknown:
        raise ValueError(f"unknown configs: {', '.join(unknown)}")
    if not configs:
        raise ValueError("at least one config is required")
    if transform_iterations < 1 or runtime_iterations < 1 or warmups < 0:
        raise ValueError("iterations must be positive and warmups cannot be negative")

    started_at = datetime.now(UTC)
    runtimes = {
        "lua51": runtime_metadata("lua51", lua51_runtime, lua51_label),
        "luau": runtime_metadata("luau", luau_runtime, luau_label),
    }
    case_runs: list[dict[str, Any]] = []
    startup: dict[str, dict[str, Any]] = {}
    tamper_outputs: dict[tuple[str, str], tuple[str, dict[str, Any]]] = {}

    with tempfile.TemporaryDirectory(prefix="lurith-benchmark-") as temporary:
        temporary_root = Path(temporary)
        for dialect, runtime_record in runtimes.items():
            if not runtime_record["available"]:
                startup[dialect] = _unavailable_execution(runtime_record["unavailable_reason"])
                continue
            extension = ".luau" if dialect == "luau" else ".lua"
            no_op = temporary_root / f"startup{extension}"
            no_op.write_text("return nil\n", encoding="utf-8")
            startup[dialect] = run_samples(
                Path(runtime_record["path"]),
                no_op,
                "",
                iterations=runtime_iterations,
                warmups=warmups,
                timeout_seconds=5.0,
            )

        for case in corpus.cases:
            source = case.source()
            for dialect in case.dialects:
                runtime_record = runtimes[dialect]
                extension = ".luau" if dialect == "luau" else ".lua"
                original_path = temporary_root / f"original-{case.case_id}-{dialect}{extension}"
                original_path.write_text(source, encoding="utf-8")
                expected_stdout = case.expected_for(dialect)
                if runtime_record["available"]:
                    original_execution = run_samples(
                        Path(runtime_record["path"]),
                        original_path,
                        expected_stdout,
                        iterations=runtime_iterations,
                        warmups=warmups,
                        timeout_seconds=case.timeout_seconds,
                    )
                else:
                    original_execution = _unavailable_execution(runtime_record["unavailable_reason"])
                    original_execution["expected_stdout"] = expected_stdout

                case_run: dict[str, Any] = {
                    "case_id": case.case_id,
                    "dialect": dialect,
                    "source_path": case.relative_path,
                    "source_sha256": case.sha256,
                    "input_bytes": len(source.encode("utf-8")),
                    "categories": list(case.categories),
                    "expected_stdout": expected_stdout,
                    "original_execution": original_execution,
                    "variants": [],
                }
                for config in configs:
                    transformation, generated_source = _transform_source(
                        source,
                        case,
                        dialect,
                        config,
                        transform_iterations,
                    )
                    variant: dict[str, Any] = {
                        "case_id": case.case_id,
                        "dialect": dialect,
                        "config": config,
                        "transformation": transformation,
                        "compatibility": "unavailable",
                        "correctness": "unavailable",
                        "generated_execution": None,
                        "execution_overhead": None,
                        "memory_overhead": None,
                    }
                    if generated_source is None:
                        failed_status = "fail" if runtime_record["available"] else "unavailable"
                        variant["compatibility"] = failed_status
                        variant["correctness"] = failed_status
                    elif not runtime_record["available"]:
                        variant["generated_execution"] = _unavailable_execution(runtime_record["unavailable_reason"])
                    elif original_execution["status"] != "pass":
                        variant["compatibility"] = "fail"
                        variant["correctness"] = "fail"
                        variant["generated_execution"] = {
                            "status": "blocked-by-original",
                            "reason": "the fixed source did not match its manifest expectation",
                        }
                    else:
                        output_path = temporary_root / f"generated-{case.case_id}-{dialect}-{config}{extension}"
                        output_path.write_text(generated_source, encoding="utf-8")
                        generated_execution = run_samples(
                            Path(runtime_record["path"]),
                            output_path,
                            expected_stdout,
                            iterations=runtime_iterations,
                            warmups=warmups,
                            timeout_seconds=case.timeout_seconds,
                        )
                        variant["generated_execution"] = generated_execution
                        variant["compatibility"] = generated_execution["runtime_status"]
                        variant["correctness"] = generated_execution["correctness_status"]
                        variant["execution_overhead"] = _overhead(
                            startup[dialect], original_execution, generated_execution
                        )
                        variant["memory_overhead"] = _memory_overhead(original_execution, generated_execution)
                    case_run["variants"].append(variant)
                    if case.case_id == corpus.tamper_case and generated_source is not None:
                        tamper_outputs[(dialect, config)] = (generated_source, transformation)
                case_runs.append(case_run)

        tamper_probes = (
            _run_tamper_probes(
                corpus=corpus,
                generated=tamper_outputs,
                runtime_records=runtimes,
                temporary_root=temporary_root,
            )
            if include_tamper and tuple(configs) == tuple(CONFIGS)
            else []
        )

    summary = _summarize(case_runs, tamper_probes)
    finished_at = datetime.now(UTC)
    return {
        "schema_version": SCHEMA_VERSION,
        "suite": "benchmark",
        "release": __version__,
        "baseline_release": corpus.baseline_version,
        "baseline_identity": {
            "engine_fingerprint_sha256": engine_fingerprint(project_root),
            "harness_fingerprint_sha256": harness_fingerprint(project_root),
            "corpus_fingerprint_sha256": corpus.fingerprint,
            "corpus_manifest": corpus.manifest_path.relative_to(project_root).as_posix(),
            "parser": parser_identity(),
        },
        "run": {
            "started_at": started_at.isoformat(),
            "finished_at": finished_at.isoformat(),
            "elapsed_seconds": (finished_at - started_at).total_seconds(),
            "python": sys.version,
            "dependencies": dependency_versions(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor() or None,
            "base_seed": BASE_SEED,
            "seed_derivation": "base + first 32 bits of sha256(base:case:dialect:config)",
            "configs": list(configs),
            "transform_iterations": transform_iterations,
            "runtime_iterations": runtime_iterations,
            "warmups": warmups,
            "memory_method": (
                "Linux /proc/<pid>/status VmHWM/VmRSS polling after exec; null when unavailable; "
                "sub-64 KiB pre-fault samples discarded"
            ),
            "timing_method": "perf_counter_ns around fresh runtime subprocesses; raw samples retained",
        },
        "runtimes": runtimes,
        "startup": startup,
        "case_runs": case_runs,
        "tamper_probes": tamper_probes,
        "summary": summary,
    }


def canonical_json(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def result_sha256(result: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(result).encode("utf-8")).hexdigest()


def write_result(path: Path, result: dict[str, Any], *, refuse_overwrite: bool = False) -> str:
    if refuse_overwrite and path.exists():
        raise FileExistsError(f"refusing to overwrite immutable baseline: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = canonical_json(result)
    path.write_text(payload, encoding="utf-8")
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
