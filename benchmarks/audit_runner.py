from __future__ import annotations

import hashlib
import json
import statistics
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from audit_output import audit_corpus, audit_source
from lurith import Obfuscator, __version__

from .runner import engine_fingerprint
from .structural_runner import STRUCTURAL_SCENARIOS, STRUCTURAL_SOURCE, _score
from .tamper_capture import TamperScenario, capture_vm

AUDIT_SCENARIOS = (
    *STRUCTURAL_SCENARIOS,
    TamperScenario("audit-staged-1", "high", 481001, "audit staged", "staged"),
    TamperScenario("audit-staged-2", "very-high", 481002, "audit staged", "staged"),
)


def _label(scenario: TamperScenario, execution_style: str) -> str:
    family = scenario.vm_family if scenario.vm_family != "auto" else scenario.config
    return f"{family}:{execution_style}"


def _prefix(capture: Any) -> str:
    encoded = capture.source.encode("utf-8")
    size = capture.result.runtime_prefix_bytes if capture.result is not None else 0
    return encoded[:size].decode("utf-8", "replace")


def _mean(values: list[float]) -> float | None:
    return statistics.fmean(values) if values else None


def _feature_summary(
    direct_records: list[dict[str, Any]],
    final_reports: list[dict[str, Any]],
    direct_corpus: dict[str, Any],
    final_corpus: dict[str, Any],
    structure_baseline: dict[str, Any],
    constant_evidence: dict[str, Any],
) -> dict[str, Any]:
    direct_scores = [record["scores"] for record in direct_records]
    final_structural = [report for report in final_reports if report["structural_runtime_recovered"]]
    return {
        "dispatcher_variance": {
            "direct_recovery_rate": _mean([score["dispatcher"] for score in direct_scores]),
            "direct_distribution": direct_corpus["dispatcher_distribution"],
            "final_recovery_rate": final_corpus["structural_runtime_recovery_rate"],
            "final_distribution": final_corpus["dispatcher_distribution"],
        },
        "opcode_recovery": {
            "used_mean": _mean([score["used_opcode_meanings"] for score in direct_scores]),
            "all_handlers_mean": _mean([score["all_handler_meanings"] for score in direct_scores]),
            "structure_baseline_used_mean": structure_baseline["summary"]["features"]["used_opcode_meanings"]["mean"],
            "structure_baseline_all_handlers_mean": structure_baseline["summary"]["features"]["all_handler_meanings"][
                "mean"
            ],
        },
        "constant_recovery": {
            "direct_record_mean": _mean([score["constants"] for score in direct_scores]),
            "final_straightforward_fixed_rate": constant_evidence["summary"]["final_straightforward_recovery_rate"],
            "final_structural_constant_entries_mean": _mean(
                [float(report["recovered_constants"]) for report in final_structural]
            ),
        },
        "metadata_recovery": {
            "record_roles_mean": _mean([score["record_layout"] for score in direct_scores]),
            "final_record_fields_mean": final_corpus["record_field_recovery_mean"],
        },
        "bootstrap_similarity": {
            "mean": direct_corpus["mean_bootstrap_similarity"],
            "maximum": direct_corpus["maximum_bootstrap_similarity"],
            "bootstrap_shape_recovery": _mean([score["bootstrap"] for score in direct_scores]),
        },
        "instruction_pattern_similarity": {
            "mean_direct_token_similarity": direct_corpus["mean_token_shingle_similarity"],
            "maximum_direct_token_similarity": direct_corpus["maximum_token_shingle_similarity"],
            "raw_fingerprints": direct_corpus["normalized_fingerprints"],
            "canonical_instruction_fingerprints": direct_corpus["canonical_instruction_fingerprints"],
            "instruction_boundary_recovery": _mean([score["instruction_boundaries"] for score in direct_scores]),
            "control_flow_recovery": _mean([score["control_flow_edges"] for score in direct_scores]),
        },
        "identifier_predictability": {
            "mean_exact_overlap": direct_corpus["mean_identifier_overlap"],
            "maximum_exact_overlap": direct_corpus["maximum_identifier_overlap"],
            "mean_entropy_bits": _mean([record["audit"]["identifier_entropy_bits"] for record in direct_records]),
        },
        "profile_fingerprints": {
            "direct_feature_fingerprints": direct_corpus["profile_feature_fingerprints"],
            "direct_repeated_groups": direct_corpus["repeated_profile_fingerprint_groups"],
            "final_feature_fingerprints": final_corpus["profile_feature_fingerprints"],
            "final_repeated_groups": final_corpus["repeated_profile_fingerprint_groups"],
        },
        "analysis_cost": {
            "direct_mean_ms": _mean([record["recovered"]["analysis_ms"] for record in direct_records]),
            "direct_maximum_ms": max(record["recovered"]["analysis_ms"] for record in direct_records),
        },
    }


def run_audit_benchmark(project_root: Path) -> dict[str, Any]:
    started = datetime.now(UTC)
    direct_sources = []
    final_sources = []
    prefixes = []
    labels = []
    direct_records = []
    final_reports = []
    for scenario in AUDIT_SCENARIOS:
        capture = capture_vm(scenario, "lua51", STRUCTURAL_SOURCE)
        score = _score(capture)
        style = capture.require_profile().execution_style
        label = _label(scenario, style)
        direct_sources.append(capture.source)
        prefixes.append(_prefix(capture))
        labels.append(label)
        score["audit"] = asdict(audit_source(capture.source))
        direct_records.append(score)
        final = Obfuscator(
            scenario.config,
            "lua51",
            seed=scenario.seed,
            vm_family=scenario.vm_family,
        ).obfuscate(STRUCTURAL_SOURCE)
        final_sources.append(final.source)
        final_reports.append(asdict(audit_source(final.source)))

    direct_corpus = asdict(audit_corpus(direct_sources, labels=labels, bootstrap_sources=prefixes))
    final_corpus = asdict(audit_corpus(final_sources, labels=labels))
    structure_path = project_root / "benchmarks" / "baselines" / "4.2.2" / "structure.json"
    structure_bytes = structure_path.read_bytes()
    structure_baseline = json.loads(structure_bytes)
    constant_evidence = json.loads(
        (project_root / "benchmarks" / "releases" / "4.2.3" / "constants.json").read_text(encoding="utf-8")
    )
    features = _feature_summary(
        direct_records,
        final_reports,
        direct_corpus,
        final_corpus,
        structure_baseline,
        constant_evidence,
    )
    finished = datetime.now(UTC)
    return {
        "schema_version": 1,
        "suite": "audit",
        "release": __version__,
        "target": {
            "engine_fingerprint_sha256": engine_fingerprint(project_root),
            "structure_baseline_sha256": hashlib.sha256(structure_bytes).hexdigest(),
            "constant_evidence_engine": constant_evidence["target"]["engine_fingerprint_sha256"],
            "sample_count": len(AUDIT_SCENARIOS),
        },
        "run": {
            "started_at": started.isoformat(),
            "finished_at": finished.isoformat(),
            "elapsed_seconds": (finished - started).total_seconds(),
        },
        "direct_records": direct_records,
        "final_reports": final_reports,
        "direct_corpus": direct_corpus,
        "final_corpus": final_corpus,
        "features": features,
        "findings": {
            "high_leakage": [
                "dispatcher and bootstrap shapes remain directly classifiable",
                "instruction boundaries and control-flow edges remain recoverable",
                "record-field roles remain highly recoverable when integrity is enabled",
                "inline handler semantics remain recognizable",
            ],
            "reduced_leakage": [
                "staged/grouped-ALU profiles lower direct opcode semantic labeling",
                "fixed final string and finite numeric constants are absent from straightforward tokens",
                "exact generated identifier overlap across outputs is low",
            ],
            "fingerprint_warning": (
                "Normalized token and feature fingerprints still cluster outputs by execution/profile structure. "
                "No single score is used."
            ),
        },
        "status": "pass",
    }


def compare_audit_results(baseline: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
    paths = (
        ("dispatcher", "dispatcher_variance", "direct_recovery_rate"),
        ("used_opcodes", "opcode_recovery", "used_mean"),
        ("all_handlers", "opcode_recovery", "all_handlers_mean"),
        ("direct_constants", "constant_recovery", "direct_record_mean"),
        ("final_constants", "constant_recovery", "final_straightforward_fixed_rate"),
        ("record_roles", "metadata_recovery", "record_roles_mean"),
        ("bootstrap_shape", "bootstrap_similarity", "bootstrap_shape_recovery"),
        ("instruction_boundaries", "instruction_pattern_similarity", "instruction_boundary_recovery"),
        ("control_flow", "instruction_pattern_similarity", "control_flow_recovery"),
    )
    cells = []
    for name, group, metric in paths:
        before = baseline["features"][group][metric]
        after = candidate["features"][group][metric]
        cells.append(
            {
                "feature": name,
                "baseline": before,
                "candidate": after,
                "delta": after - before if before is not None and after is not None else None,
            }
        )
    return {"format": 1, "cells": cells}


def audit_json(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2, sort_keys=True) + "\n"
