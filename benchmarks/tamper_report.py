from __future__ import annotations

import json
from pathlib import Path
from typing import Any

OUTCOME_ORDER = (
    "correctly detected/rejected",
    "accepted unchanged",
    "wrong result",
    "crash",
    "unrelated failure",
)


def _percent(value: Any) -> str:
    return "n/a" if value is None else f"{float(value) * 100:.1f}%"


def _record_index(result: dict[str, Any]) -> dict[tuple[str, str, str], dict[str, Any]]:
    return {
        (record["scenario_id"], record["dialect"], record["mutation_id"]): record
        for record in result.get("mutations", [])
    }


def compare_tamper_results(baseline: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
    baseline_records = _record_index(baseline)
    candidate_records = _record_index(candidate)
    keys = sorted(set(baseline_records) | set(candidate_records))
    cells = []
    improved = regressed = changed = 0
    resistance_rank = {
        "correctly detected/rejected": 4,
        "accepted unchanged": 3,
        "wrong result": 2,
        "crash": 1,
        "unrelated failure": 0,
    }
    for key in keys:
        before = baseline_records.get(key)
        after = candidate_records.get(key)
        if before is None or after is None:
            cells.append(
                {
                    "scenario_id": key[0],
                    "dialect": key[1],
                    "mutation_id": key[2],
                    "status": "added" if before is None else "missing",
                    "baseline_outcome": before.get("outcome") if before else None,
                    "candidate_outcome": after.get("outcome") if after else None,
                }
            )
            continue
        before_outcome = before.get("outcome")
        after_outcome = after.get("outcome")
        status = "unchanged"
        # Benign controls improve only by becoming accepted unchanged; harmful mutations use resistance rank.
        if before.get("harmful") is False:
            if before_outcome != after_outcome:
                status = "improved" if after_outcome == "accepted unchanged" else "regressed"
        elif before_outcome != after_outcome:
            status = (
                "improved"
                if resistance_rank.get(after_outcome, -1) > resistance_rank.get(before_outcome, -1)
                else "regressed"
            )
        if status != "unchanged":
            changed += 1
            improved += int(status == "improved")
            regressed += int(status == "regressed")
        cells.append(
            {
                "scenario_id": key[0],
                "dialect": key[1],
                "mutation_id": key[2],
                "category": after.get("category"),
                "harmful": after.get("harmful"),
                "status": status,
                "baseline_outcome": before_outcome,
                "candidate_outcome": after_outcome,
                "baseline_detector": before.get("observed_detector"),
                "candidate_detector": after.get("observed_detector"),
            }
        )
    return {
        "format": 1,
        "baseline_release": baseline.get("release"),
        "candidate_release": candidate.get("release"),
        "same_scenarios": set(baseline_records) == set(candidate_records),
        "changed_cells": changed,
        "improved_cells": improved,
        "regressed_cells": regressed,
        "cells": cells,
        "note": (
            "Crashes rank below explicit detections and are never treated as successful detection. "
            "Semantic/runtime cost gates must be evaluated separately before keeping an improvement."
        ),
    }


def render_tamper_markdown(result: dict[str, Any], comparison: dict[str, Any] | None = None) -> str:
    summary = result["summary"]
    total = summary["total"]
    target = result["target"]
    run = result["run"]
    lines = [
        f"# Lurith {result['release']} — adversarial tamper benchmark",
        "",
        f"**Framework status:** `{summary['status']}`  ",
        f"**Target engine matches main benchmark:** `{'yes' if target['engine_matches_baseline'] else 'no'}`  ",
        f"**Benchmark baseline SHA-256:** `{target['baseline_result_sha256']}`  ",
        f"**Target engine fingerprint:** `{target['engine_fingerprint_sha256']}`  ",
        f"**Harness fingerprint:** `{target['tamper_harness_fingerprint_sha256']}`  ",
        f"**Output layer:** `{target['output_layer']}`",
        "",
        (
            "This benchmark changes no integrity mechanism. It mutates frozen 4.2.2 function-VM output and records "
            "what the existing runtime actually does."
        ),
        "",
        "## Classification contract",
        "",
        "Every measured mutation receives exactly one outcome:",
        "",
        "- `accepted unchanged` — clean exit and exact expected stdout;",
        "- `correctly detected/rejected` — an attributable generated opaque rejection token;",
        "- `wrong result` — clean exit with changed observable output;",
        "- `crash` — timeout, signal, or generic Lua exception;",
        "- `unrelated failure` — harness/control/spawn failure or a benign false positive.",
        "",
        (
            "A crash is never detection. Detector attribution uses the four per-profile opaque token families plus "
            "the exact mutated dependency and first reachable check."
        ),
        "",
        "## Run identity",
        "",
        f"- started: `{run['started_at']}`",
        f"- elapsed: `{run['elapsed_seconds']:.3f} s`",
        f"- scenarios: `{run['scenario_count']}` per dialect",
        f"- mutation definitions: `{run['mutation_count']}`",
        f"- host: `{run['platform']}` / `{run['machine']}`",
        "",
        "| Dialect | Runtime | SHA-256 | Available |",
        "|---|---|---|---:|",
    ]
    for dialect in ("lua51", "luau"):
        runtime = result["runtimes"][dialect]
        lines.append(
            f"| {dialect} | {runtime.get('label') or 'n/a'} | `{runtime.get('sha256') or 'n/a'}` | "
            f"{'yes' if runtime['available'] else 'no'} |"
        )

    lines.extend(
        [
            "",
            "## Fixed scenarios",
            "",
            "| Scenario | Dialect | Config | Integrity | Packed | Dispatcher/bootstrap | Source hash | Control |",
            "|---|---|---|---|---:|---|---|---|",
        ]
    )
    for scenario in result["scenarios"]:
        profile = scenario["profile_details"]
        control = scenario["control_execution"]
        control_passed = (
            control["status"] == "completed"
            and control["returncode"] == 0
            and control["stdout"] == run["expected_stdout"]
            and control["stderr"] == ""
        )
        lines.append(
            f"| {scenario['scenario_id']} | {scenario['dialect']} | {scenario['config']} | "
            f"{scenario['anti_tamper_mode']} | {'yes' if profile['packed_bytecode'] else 'no'} | "
            f"{profile['dispatcher']}/{profile['bootstrap_shape']} | `{scenario['source_sha256']}` | "
            f"{'pass' if control_passed else 'fail'} |"
        )

    lines.extend(
        [
            "",
            "## Overall mutation outcomes",
            "",
            "| Metric | Value |",
            "|---|---:|",
            f"| Mutation records | {result['summary']['mutation_records']} |",
            f"| Measured | {total['measured']} |",
            f"| Skipped as not applicable | {total['skipped']} |",
            f"| Framework errors | {total['framework_errors']} |",
            f"| Harmful probes | {total['harmful']} |",
            f"| Correctly detected/rejected | {total['correctly detected/rejected']} |",
            f"| Accepted unchanged | {total['accepted unchanged']} |",
            f"| Wrong result | {total['wrong result']} |",
            f"| Crash | {total['crash']} |",
            f"| Unrelated failure | {total['unrelated failure']} |",
            f"| Harmful detection rate | {_percent(total['harmful_detection_rate'])} |",
            f"| Benign false positives | {total['false_positives']} |",
            f"| Benign false-positive rate | {_percent(total['benign_false_positive_rate'])} |",
            f"| Weak boundary cells | {summary['weak_boundary_count']} |",
            (f"| Weak cells with integrity enabled | {summary['integrity_enabled_weak_boundary_count']} |"),
            "",
            "## Outcomes by mutation category",
            "",
            (
                "| Category | Measured | Harmful | Detected | Accepted | Wrong | Crash | Unrelated | "
                "Detection rate | False positives |"
            ),
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for category, values in summary["by_category"].items():
        lines.append(
            f"| {category} | {values['measured']} | {values['harmful']} | "
            f"{values['correctly detected/rejected']} | {values['accepted unchanged']} | "
            f"{values['wrong result']} | {values['crash']} | {values['unrelated failure']} | "
            f"{_percent(values['harmful_detection_rate'])} | {values['false_positives']} |"
        )

    lines.extend(
        [
            "",
            "## Outcomes by config",
            "",
            "| Config | Integrity | Measured | Harmful | Detected | Accepted | Wrong | Crash | Detection rate |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    mode_by_config = {scenario["config"]: scenario["anti_tamper_mode"] for scenario in result["scenarios"]}
    for config, values in summary["by_config"].items():
        lines.append(
            f"| {config} | {mode_by_config[config]} | {values['measured']} | {values['harmful']} | "
            f"{values['correctly detected/rejected']} | {values['accepted unchanged']} | "
            f"{values['wrong result']} | {values['crash']} | "
            f"{_percent(values['harmful_detection_rate'])} |"
        )

    lines.extend(["", "## Attributed detectors", "", "| Detector | Hits |", "|---|---:|"])
    for detector, count in summary["detectors"].items():
        lines.append(f"| {detector} | {count} |")

    lines.extend(
        [
            "",
            "## Every mutation cell",
            "",
            (
                "| Scenario | Dialect | Mutation | Category | Harmful | Status | Outcome | Expected detector | "
                "Observed detector |"
            ),
            "|---|---|---|---|---:|---|---|---|---|",
        ]
    )
    for record in result["mutations"]:
        lines.append(
            f"| {record['scenario_id']} | {record['dialect']} | {record['mutation_id']} | "
            f"{record['category']} | {'yes' if record['harmful'] else 'no'} | {record['status']} | "
            f"{record.get('outcome') or 'n/a'} | {record.get('expected_detector') or 'none'} | "
            f"{record.get('observed_detector') or 'none'} |"
        )

    lines.extend(
        [
            "",
            "## Weak protection boundaries",
            "",
            "These harmful cells were not explicitly detected. Crashes remain failures, not successful protection.",
            "",
            "| Scenario | Dialect | Config | Integrity | Mutation | Category | Outcome | Target |",
            "|---|---|---|---|---|---|---|---|",
        ]
    )
    for weak in summary["weak_boundaries"]:
        lines.append(
            f"| {weak['scenario_id']} | {weak['dialect']} | {weak['config']} | "
            f"{weak['anti_tamper_mode']} | {weak['mutation_id']} | {weak['category']} | "
            f"{weak['outcome']} | {weak.get('target') or 'n/a'} |"
        )
    if not summary["weak_boundaries"]:
        lines.append("| none | n/a | n/a | n/a | n/a | n/a | n/a | n/a |")

    lines.extend(
        [
            "",
            "### integrity work evidence: weak cells with integrity enabled",
            "",
            "| Scenario | Dialect | Integrity | Mutation | Category | Outcome |",
            "|---|---|---|---|---|---|",
        ]
    )
    for weak in summary["integrity_enabled_weak_boundaries"]:
        lines.append(
            f"| {weak['scenario_id']} | {weak['dialect']} | {weak['anti_tamper_mode']} | "
            f"{weak['mutation_id']} | {weak['category']} | {weak['outcome']} |"
        )
    if not summary["integrity_enabled_weak_boundaries"]:
        lines.append("| none | n/a | n/a | n/a | n/a | n/a |")

    lines.extend(["", "## Framework errors and attribution mismatches", ""])
    if summary["control_failures"]:
        lines.append(f"- control failures: `{', '.join(summary['control_failures'])}`")
    if summary["deterministic_generation_failures"]:
        lines.append(
            f"- deterministic generation failures: `{', '.join(summary['deterministic_generation_failures'])}`"
        )
    if summary["attribution_mismatches"]:
        for mismatch in summary["attribution_mismatches"]:
            lines.append(
                f"- `{mismatch['scenario_id']}/{mismatch['dialect']}/{mismatch['mutation_id']}`: "
                f"expected `{mismatch['expected']}`, observed `{mismatch['observed']}`"
            )
    framework_records = [record for record in result["mutations"] if record["status"] == "framework-error"]
    for record in framework_records:
        lines.append(f"- `{record['scenario_id']}/{record['dialect']}/{record['mutation_id']}`: {record.get('reason')}")
    if (
        not summary["control_failures"]
        and not summary["deterministic_generation_failures"]
        and not summary["attribution_mismatches"]
        and not framework_records
    ):
        lines.append("No framework errors, control failures, nondeterminism, or detector-attribution mismatches.")

    lines.extend(
        [
            "",
            "## Scope and limitations",
            "",
            (
                "- This baseline targets the function-VM output layer so randomized records and runtime state can "
                "be mutated exactly."
            ),
            (
                "- main benchmark already covers final emitted output, outer passes, and a final-output wrapper-guard "
                "smoke mutation."
            ),
            (
                "- Results measure these fixed programs, profiles, seeds, call schedule, and runtime binaries; "
                "they do not prove universal resistance."
            ),
            "- No integrity work integrity mechanism was added while collecting this baseline.",
        ]
    )

    if comparison is not None:
        lines.extend(
            [
                "",
                "## Candidate comparison",
                "",
                f"- same cells: **{'yes' if comparison['same_scenarios'] else 'no'}**",
                f"- changed: **{comparison['changed_cells']}**",
                f"- improved: **{comparison['improved_cells']}**",
                f"- regressed: **{comparison['regressed_cells']}**",
                "",
                "| Scenario | Dialect | Mutation | Status | Baseline | Candidate |",
                "|---|---|---|---|---|---|",
            ]
        )
        for cell in comparison["cells"]:
            if cell["status"] == "unchanged":
                continue
            lines.append(
                f"| {cell['scenario_id']} | {cell['dialect']} | {cell['mutation_id']} | "
                f"{cell['status']} | {cell.get('baseline_outcome') or 'n/a'} | "
                f"{cell.get('candidate_outcome') or 'n/a'} |"
            )
        lines.extend(["", comparison["note"]])

    return "\n".join(lines) + "\n"


def load_tamper_result(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))
