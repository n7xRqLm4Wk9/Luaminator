from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _number(value: Any, digits: int = 2) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def _percent(value: Any) -> str:
    if value is None:
        return "n/a"
    return f"{float(value) * 100:.1f}%"


def _median(record: Any, section: str = "duration_ms") -> float | None:
    if not isinstance(record, dict):
        return None
    values = record.get(section)
    if not isinstance(values, dict):
        return None
    median = values.get("median")
    return float(median) if isinstance(median, (int, float)) else None


def _variant_index(result: dict[str, Any]) -> dict[tuple[str, str, str], tuple[dict[str, Any], dict[str, Any]]]:
    return {
        (case["case_id"], case["dialect"], variant["config"]): (case, variant)
        for case in result.get("case_runs", [])
        for variant in case.get("variants", [])
    }


def compare_results(baseline: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
    baseline_cells = _variant_index(baseline)
    candidate_cells = _variant_index(candidate)
    keys = sorted(set(baseline_cells) | set(candidate_cells))
    runtime_comparability = {}
    for dialect in ("lua51", "luau"):
        baseline_runtime = baseline.get("runtimes", {}).get(dialect, {})
        candidate_runtime = candidate.get("runtimes", {}).get(dialect, {})
        runtime_comparability[dialect] = (
            baseline_runtime.get("available") is True
            and candidate_runtime.get("available") is True
            and baseline_runtime.get("sha256") == candidate_runtime.get("sha256")
        )

    cells: list[dict[str, Any]] = []
    status_regressions: list[dict[str, str]] = []
    for key in keys:
        baseline_pair = baseline_cells.get(key)
        candidate_pair = candidate_cells.get(key)
        case_id, dialect, config = key
        if baseline_pair is None or candidate_pair is None:
            status = "added" if baseline_pair is None else "missing"
            cell = {
                "case_id": case_id,
                "dialect": dialect,
                "config": config,
                "status": status,
            }
            cells.append(cell)
            if status == "missing":
                status_regressions.append({**cell, "reason": "candidate is missing a baseline cell"})
            continue
        baseline_case, baseline_variant = baseline_pair
        candidate_case, candidate_variant = candidate_pair
        baseline_transform = baseline_variant["transformation"]
        candidate_transform = candidate_variant["transformation"]
        baseline_bytes = baseline_transform.get("metrics", {}).get("output_bytes")
        candidate_bytes = candidate_transform.get("metrics", {}).get("output_bytes")
        output_delta = (
            candidate_bytes - baseline_bytes if baseline_bytes is not None and candidate_bytes is not None else None
        )
        output_percent = output_delta / baseline_bytes if output_delta is not None and baseline_bytes else None
        baseline_compile = _median(baseline_transform)
        candidate_compile = _median(candidate_transform)
        baseline_runtime = _median(baseline_variant.get("generated_execution"))
        candidate_runtime = _median(candidate_variant.get("generated_execution"))
        runtime_delta = (
            candidate_runtime - baseline_runtime
            if runtime_comparability[dialect] and baseline_runtime is not None and candidate_runtime is not None
            else None
        )
        runtime_percent = runtime_delta / baseline_runtime if runtime_delta is not None and baseline_runtime else None
        baseline_rss = _median(baseline_variant.get("generated_execution"), "peak_rss_kib")
        candidate_rss = _median(candidate_variant.get("generated_execution"), "peak_rss_kib")
        memory_delta = (
            candidate_rss - baseline_rss
            if runtime_comparability[dialect] and baseline_rss is not None and candidate_rss is not None
            else None
        )
        cell = {
            "case_id": case_id,
            "dialect": dialect,
            "config": config,
            "status": "compared",
            "baseline": {
                "transformation": baseline_transform["status"],
                "compatibility": baseline_variant["compatibility"],
                "correctness": baseline_variant.get("correctness", baseline_variant["compatibility"]),
                "output_bytes": baseline_bytes,
                "transform_median_ms": baseline_compile,
                "runtime_median_ms": baseline_runtime,
                "peak_rss_kib": baseline_rss,
                "audit": baseline_transform.get("audit"),
            },
            "candidate": {
                "transformation": candidate_transform["status"],
                "compatibility": candidate_variant["compatibility"],
                "correctness": candidate_variant.get("correctness", candidate_variant["compatibility"]),
                "output_bytes": candidate_bytes,
                "transform_median_ms": candidate_compile,
                "runtime_median_ms": candidate_runtime,
                "peak_rss_kib": candidate_rss,
                "audit": candidate_transform.get("audit"),
            },
            "delta": {
                "output_bytes": output_delta,
                "output_percent": output_percent,
                "transform_median_ms": (
                    candidate_compile - baseline_compile
                    if baseline_compile is not None and candidate_compile is not None
                    else None
                ),
                "runtime_median_ms": runtime_delta,
                "runtime_percent": runtime_percent,
                "peak_rss_kib": memory_delta,
            },
            "runtime_comparable": runtime_comparability[dialect],
            "categories": candidate_case.get("categories", baseline_case.get("categories", [])),
        }
        cells.append(cell)
        if baseline_transform["status"] == "pass" and candidate_transform["status"] != "pass":
            status_regressions.append(
                {
                    "case_id": case_id,
                    "dialect": dialect,
                    "config": config,
                    "reason": "transformation regressed from pass",
                }
            )
        if baseline_variant["compatibility"] == "pass" and candidate_variant["compatibility"] != "pass":
            status_regressions.append(
                {
                    "case_id": case_id,
                    "dialect": dialect,
                    "config": config,
                    "reason": "runtime compatibility regressed from pass",
                }
            )
        baseline_correctness = baseline_variant.get("correctness", baseline_variant["compatibility"])
        candidate_correctness = candidate_variant.get("correctness", candidate_variant["compatibility"])
        if baseline_correctness == "pass" and candidate_correctness != "pass":
            status_regressions.append(
                {
                    "case_id": case_id,
                    "dialect": dialect,
                    "config": config,
                    "reason": "observable correctness regressed from pass",
                }
            )
    return {
        "format": 1,
        "baseline_release": baseline.get("release"),
        "candidate_release": candidate.get("release"),
        "baseline_engine_fingerprint": baseline.get("baseline_identity", {}).get("engine_fingerprint_sha256"),
        "candidate_engine_fingerprint": candidate.get("baseline_identity", {}).get("engine_fingerprint_sha256"),
        "baseline_harness_fingerprint": baseline.get("baseline_identity", {}).get("harness_fingerprint_sha256"),
        "candidate_harness_fingerprint": candidate.get("baseline_identity", {}).get("harness_fingerprint_sha256"),
        "same_harness": (
            baseline.get("baseline_identity", {}).get("harness_fingerprint_sha256") is not None
            and baseline.get("baseline_identity", {}).get("harness_fingerprint_sha256")
            == candidate.get("baseline_identity", {}).get("harness_fingerprint_sha256")
        ),
        "same_corpus": (
            baseline.get("baseline_identity", {}).get("corpus_fingerprint_sha256")
            == candidate.get("baseline_identity", {}).get("corpus_fingerprint_sha256")
        ),
        "runtime_comparability": runtime_comparability,
        "status_regressions": status_regressions,
        "cells": cells,
        "note": (
            "Every cell is retained. Timing and memory deltas are null when runtime binary hashes differ. "
            "Release thresholds are applied separately by release_check.py."
        ),
    }


def _failure_details(result: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    for case in result["case_runs"]:
        original = case["original_execution"]
        if original["status"] == "fail":
            failures.append(
                f"- `{case['case_id']}/{case['dialect']}/original`: fixed source did not match the manifest."
            )
        for variant in case["variants"]:
            key = f"{case['case_id']}/{case['dialect']}/{variant['config']}"
            transform = variant["transformation"]
            if transform["status"] != "pass":
                failures.append(f"- `{key}` transformation: `{transform.get('error_type')}` — {transform.get('error')}")
            if variant["compatibility"] == "fail" or variant.get("correctness") == "fail":
                execution = variant.get("generated_execution") or {}
                samples = execution.get("samples", []) if isinstance(execution, dict) else []
                first = samples[0] if samples else {}
                failures.append(
                    f"- `{key}` runtime/correctness: return={first.get('returncode')}, "
                    f"stdout={first.get('stdout')!r}, stderr={first.get('stderr')!r}"
                )
    return failures


def render_markdown(result: dict[str, Any], comparison: dict[str, Any] | None = None) -> str:
    summary = result["summary"]
    identity = result["baseline_identity"]
    run = result["run"]
    lines = [
        f"# Lurith {result['release']} — benchmark report",
        "",
        f"**Status:** `{summary['status']}`  ",
        f"**Started:** `{run['started_at']}`  ",
        f"**Elapsed:** `{run['elapsed_seconds']:.3f} s`  ",
        f"**Engine fingerprint:** `{identity['engine_fingerprint_sha256']}`  ",
        f"**Harness fingerprint:** `{identity['harness_fingerprint_sha256']}`  ",
        f"**Corpus fingerprint:** `{identity['corpus_fingerprint_sha256']}`",
        "",
        (
            "This report keeps each case/dialect/config result visible. Aggregate counts are navigation aids, "
            "not substitutes for per-cell evidence."
        ),
        "",
        "## Reproduction settings",
        "",
        f"- configs: `{', '.join(run['configs'])}`",
        f"- deterministic base seed: `{run['base_seed']}`",
        f"- transformation iterations: `{run['transform_iterations']}`",
        f"- runtime iterations: `{run['runtime_iterations']}` after `{run['warmups']}` warm-up(s)",
        f"- timing: {run['timing_method']}",
        f"- memory: {run['memory_method']}",
        f"- host: `{run['platform']}` / `{run['machine']}`",
        (f"- parser manifest SHA-256: `{identity.get('parser', {}).get('manifest_sha256') or 'unavailable'}`"),
        f"- parser packages: `{run.get('dependencies', {})}`",
        "",
        "## Runtime identity and startup",
        "",
        "| Dialect | Available | Label | Binary SHA-256 | Startup median ms | Peak RSS KiB |",
        "|---|---:|---|---|---:|---:|",
    ]
    for dialect in ("lua51", "luau"):
        runtime = result["runtimes"][dialect]
        startup = result["startup"][dialect]
        lines.append(
            f"| {dialect} | {'yes' if runtime['available'] else 'no'} | {runtime.get('label') or 'n/a'} | "
            f"`{runtime.get('sha256') or 'n/a'}` | {_number(_median(startup))} | "
            f"{_number(_median(startup, 'peak_rss_kib'), 0)} |"
        )

    lines.extend(
        [
            "",
            "## Aggregate coverage (never used to hide cell failures)",
            "",
            "| Metric | Value |",
            "|---|---:|",
            f"| Case/dialect runs | {summary['case_dialect_runs']} |",
            f"| Variant cells | {summary['variant_cells']} |",
            f"| Transformations passed | {summary['transformations_passed']} |",
            f"| Transformations failed | {summary['transformations_failed']} |",
            f"| Transformation success rate | {_percent(summary['transformation_success_rate'])} |",
            f"| Runtime compatibility passed | {summary['compatibility_passed']} |",
            f"| Runtime compatibility failed | {summary['compatibility_failed']} |",
            f"| Runtime compatibility unavailable | {summary['compatibility_unavailable']} |",
            f"| Runtime compatibility success rate | {_percent(summary['compatibility_success_rate'])} |",
            f"| Observable correctness passed | {summary['correctness_passed']} |",
            f"| Observable correctness failed | {summary['correctness_failed']} |",
            f"| Observable correctness unavailable | {summary['correctness_unavailable']} |",
            f"| Observable correctness success rate | {_percent(summary['correctness_success_rate'])} |",
            f"| Audit cells with stable fingerprints | {summary['audit_cells_with_stable_fingerprints']} |",
            "",
            "### Compatibility by dialect",
            "",
            (
                "| Dialect | Cells | Transform pass | Runtime pass | Runtime fail | Correct pass | "
                "Correct fail | Unavailable |"
            ),
            "|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for dialect, values in summary["by_dialect"].items():
        lines.append(
            f"| {dialect} | {values['cells']} | {values['transformation_passed']} | "
            f"{values['compatibility_passed']} | {values['compatibility_failed']} | "
            f"{values['correctness_passed']} | {values['correctness_failed']} | "
            f"{values['compatibility_unavailable']} |"
        )

    lines.extend(
        [
            "",
            "## Every benchmark cell",
            "",
            (
                "`Raw ×` includes process startup. `Adjusted ×` is omitted when original execution is below "
                "the noise floor after subtracting no-op startup. Raw timing and memory samples are retained in JSON."
            ),
            "",
            (
                "| Case | Dialect | Config | Transform | Runtime | Correct | Output B | Expansion | Transform ms | "
                "Original ms | Generated ms | Raw × | Adjusted × | RSS KiB (O/G) | VM funcs |"
            ),
            "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for case in result["case_runs"]:
        original_ms = _median(case["original_execution"])
        for variant in case["variants"]:
            transform = variant["transformation"]
            metrics = transform.get("metrics", {})
            generated = variant.get("generated_execution")
            overhead = variant.get("execution_overhead") or {}
            memory = variant.get("memory_overhead") or {}
            input_bytes = metrics.get("input_bytes")
            output_bytes = metrics.get("output_bytes")
            expansion = output_bytes / input_bytes if input_bytes and output_bytes is not None else None
            rss_pair = (
                f"{_number(memory.get('original_peak_rss_kib'), 0)}/{_number(memory.get('generated_peak_rss_kib'), 0)}"
            )
            lines.append(
                f"| {case['case_id']} | {case['dialect']} | {variant['config']} | "
                f"{transform['status']} | {variant['compatibility']} | {variant.get('correctness', 'n/a')} | "
                f"{_number(output_bytes, 0)} | "
                f"{_number(expansion)} | {_number(_median(transform))} | {_number(original_ms)} | "
                f"{_number(_median(generated))} | {_number(overhead.get('raw_runtime_ratio'))} | "
                f"{_number(overhead.get('startup_adjusted_runtime_ratio'))} | {rss_pair} | "
                f"{_number(metrics.get('virtualized_functions'), 0)} |"
            )

    lines.extend(
        [
            "",
            "## Output-audit findings by cell",
            "",
            "These are feature measurements, not a combined obfuscation score.",
            "",
            (
                "| Case | Dialect | Config | Stable fingerprints | Numeric runs | Packed runs | While markers | "
                "Repeat markers | string.byte calls |"
            ),
            "|---|---|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for case in result["case_runs"]:
        for variant in case["variants"]:
            audit = variant["transformation"].get("audit")
            if audit is None:
                values = ["n/a"] * 6
            else:
                values = [
                    str(len(audit["stable_fingerprints"])),
                    str(audit["numeric_table_runs"]),
                    str(audit["packed_blob_runs"]),
                    str(audit["while_dispatch_markers"]),
                    str(audit["repeat_dispatch_markers"]),
                    str(audit["string_byte_calls"]),
                ]
            lines.append(
                f"| {case['case_id']} | {case['dialect']} | {variant['config']} | " + " | ".join(values) + " |"
            )

    tamper = summary["tamper"]
    lines.extend(
        [
            "",
            "## Tamper smoke baseline",
            "",
            (
                f"- all-profile harmful detection: **{tamper['detected_harmful_probes']}/"
                f"{tamper['measured_harmful_probes']}** ({_percent(tamper['all_profile_detection_rate'])})"
            ),
            (
                f"- integrity-enabled harmful detection: **{tamper['integrity_enabled_detections']}/"
                f"{tamper['integrity_enabled_probes']}** "
                f"({_percent(tamper['integrity_enabled_detection_rate'])})"
            ),
            (
                f"- benign false positives: **{tamper['benign_false_positives']}/"
                f"{tamper['measured_benign_probes']}** ({_percent(tamper['benign_false_positive_rate'])})"
            ),
            f"- limitation: {tamper['limitations']}",
            "",
            "A crash is never counted as detection. The JSON includes expected and observed detector names.",
            "",
            (
                "| Dialect | Config | Mutation | Harmful | Integrity | Classification | Expected detector | "
                "Observed detector |"
            ),
            "|---|---|---|---:|---|---|---|---|",
        ]
    )
    for probe in result["tamper_probes"]:
        lines.append(
            f"| {probe['dialect']} | {probe['config']} | {probe['mutation']} | "
            f"{'yes' if probe['harmful'] else 'no'} | {probe.get('anti_tamper_mode', 'n/a')} | "
            f"{probe['classification']} | {probe.get('expected_detector') or 'none'} | "
            f"{probe.get('observed_detector') or 'none'} |"
        )

    failures = _failure_details(result)
    lines.extend(["", "## Failures and unavailable evidence", ""])
    if failures:
        lines.extend(failures)
    else:
        lines.append("No transformation or runtime-correctness failures were recorded.")
    unavailable = [dialect for dialect, runtime in result["runtimes"].items() if not runtime["available"]]
    if unavailable:
        lines.append(f"- Runtime evidence unavailable for: `{', '.join(unavailable)}`. This is not counted as a pass.")

    lines.extend(
        [
            "",
            "## Interpretation limits",
            "",
            "- Fresh-process timings include scheduler and process-launch noise; consult raw samples.",
            "- Startup-adjusted ratios are omitted near the timer/process-startup noise floor.",
            "- `/proc` memory polling can miss very short-lived peaks; unavailable values remain `null`/`n/a`.",
            (
                "- This records the baseline. It does not claim the smoke tamper probe represents broad "
                "tamper resistance."
            ),
        ]
    )

    if comparison is not None:
        lines.extend(
            [
                "",
                "## Baseline comparison",
                "",
                f"- same corpus: **{'yes' if comparison['same_corpus'] else 'no'}**",
                f"- same benchmark harness: **{'yes' if comparison['same_harness'] else 'no'}**",
                f"- status regressions: **{len(comparison['status_regressions'])}**",
                (
                    f"- runtime comparability: `lua51={comparison['runtime_comparability']['lua51']}`, "
                    f"`luau={comparison['runtime_comparability']['luau']}`"
                ),
                "",
                (
                    "| Case | Dialect | Config | Base runtime | Candidate runtime | Base correct | Candidate correct | "
                    "Output Δ | Output Δ% | Runtime Δ% |"
                ),
                "|---|---|---|---|---|---|---|---:|---:|---:|",
            ]
        )
        for cell in comparison["cells"]:
            if cell["status"] != "compared":
                lines.append(
                    f"| {cell['case_id']} | {cell['dialect']} | {cell['config']} | {cell['status']} | "
                    "n/a | n/a | n/a | n/a | n/a | n/a |"
                )
                continue
            delta = cell["delta"]
            lines.append(
                f"| {cell['case_id']} | {cell['dialect']} | {cell['config']} | "
                f"{cell['baseline']['compatibility']} | {cell['candidate']['compatibility']} | "
                f"{cell['baseline']['correctness']} | {cell['candidate']['correctness']} | "
                f"{_number(delta['output_bytes'], 0)} | {_percent(delta['output_percent'])} | "
                f"{_percent(delta['runtime_percent'])} |"
            )
        lines.extend(["", comparison["note"]])

    return "\n".join(lines) + "\n"


def load_result(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))
