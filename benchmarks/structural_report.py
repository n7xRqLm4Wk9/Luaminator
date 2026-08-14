from __future__ import annotations

from typing import Any


def _percent(value: Any) -> str:
    return "n/a" if value is None else f"{float(value) * 100:.1f}%"


def _number(value: Any, digits: int = 2) -> str:
    return "n/a" if value is None else f"{float(value):.{digits}f}"


def render_structural_markdown(result: dict[str, Any]) -> str:
    summary = result["summary"]
    lines = [
        f"# Lurith {result['release']} — structural recovery benchmark",
        "",
        f"**Status:** `{summary['status']}`  ",
        f"**Engine fingerprint:** `{result['target']['engine_fingerprint_sha256']}`  ",
        f"**Scenarios:** `{summary['scenario_count']}`  ",
        f"**Elapsed:** `{result['run']['elapsed_seconds']:.3f} s`",
        "",
        result["target"]["note"],
        "",
        "## Method",
        "",
        (
            "The analyzer receives emitted Lua only. Captured compiler structures are used afterward as scoring "
            "ground truth, not as analyzer input. It discovers the runtime, infers record-field roles from use "
            "sites, extracts table or packed code, reverses emitted affine decoders, infers handler arity/meaning, "
            "decodes instructions, and normalizes blocks/edges/constants."
        ),
        "",
        "## Feature-level recovery",
        "",
        "| Feature | Mean recovery | Minimum | Maximum | Samples |",
        "|---|---:|---:|---:|---:|",
    ]
    labels = {
        "dispatcher": "Dispatcher shape",
        "bootstrap": "Bootstrap shape",
        "packing": "Packed/table representation",
        "record_layout": "Record-field roles",
        "constants": "Constant pool",
        "code_words": "Encoded code words",
        "instruction_boundaries": "Instruction boundaries",
        "instruction_boundaries_exact": "Exact boundary set",
        "used_opcode_meanings": "Used opcode meanings",
        "all_handler_meanings": "All real handler meanings",
        "basic_blocks": "Basic blocks",
        "control_flow_edges": "Control-flow edges",
        "function_boundaries": "VM function boundaries",
    }
    for name, values in summary["features"].items():
        lines.append(
            f"| {labels.get(name, name)} | {_percent(values['mean'])} | "
            f"{_percent(values['minimum'])} | {_percent(values['maximum'])} | {values['samples']} |"
        )

    lines.extend(
        [
            "",
            "## Representation variance and canonical collapse",
            "",
            (
                "| Group | Samples | Raw variants | Canonical variants | Collapse rate | Analysis median ms | "
                "Mean bytes | Lua × | Luau × |"
            ),
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for name, values in summary["groups"].items():
        runtime = values["median_runtime_ratio"]
        lines.append(
            f"| {name} | {values['samples']} | {values['raw_representation_variants']} | "
            f"{values['canonical_variants']} | {_percent(values['normalized_collapse_rate'])} | "
            f"{_number(values['median_analysis_ms'], 3)} | {_number(values['mean_output_bytes'], 0)} | "
            f"{_number(runtime.get('lua51'))} | {_number(runtime.get('luau'))} |"
        )

    lines.extend(
        [
            "",
            "## Every scenario",
            "",
            (
                "| Scenario | Config | Family | Dispatcher | Bootstrap | Packed | Fields | Constants | Code | "
                "Boundaries | Used opcodes | Blocks | Edges | Analysis ms |"
            ),
            "|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for record in result["scenarios"]:
        scores = record["scores"]
        recovered = record["recovered"]
        lines.append(
            f"| {record['scenario_id']} | {record['config']} | {record['vm_family']} | "
            f"{recovered['dispatcher']} | {recovered['bootstrap']} | {recovered['packed']} | "
            f"{_percent(scores['record_layout'])} | {_percent(scores['constants'])} | "
            f"{_percent(scores['code_words'])} | {_percent(scores['instruction_boundaries'])} | "
            f"{_percent(scores['used_opcode_meanings'])} | {_percent(scores['basic_blocks'])} | "
            f"{_percent(scores['control_flow_edges'])} | {_number(recovered['analysis_ms'], 3)} |"
        )

    findings = summary["findings"]
    lines.extend(
        [
            "",
            "## Findings",
            "",
            f"- **Normalization:** {findings['normalization']}",
            "- **Negligible or low measured resistance:**",
        ]
    )
    lines.extend(f"  - {item}" for item in findings["negligible_or_low_measured_resistance"])
    lines.append("- **Remaining friction:**")
    lines.extend(f"  - {item}" for item in findings["remaining_friction"])
    lines.extend(
        [
            "",
            "## Design consequence",
            "",
            (
                "Production changes may address only the recovery weaknesses measured here. More random names, affine "
                "arithmetic, record shuffles, or packed blobs alone are not justified: this analyzer canonicalized "
                "them cheaply. Any new VM profile must lower normalized recovery or raise measured analysis cost "
                "while independently passing correctness, tamper, compatibility, and performance tests."
            ),
            "",
            "## Limitations",
            "",
            (
                "- The fixed corpus emphasizes the currently supported statement VM and does not represent every "
                "source program."
            ),
            (
                "- Static handler signatures recover used semantics well; unused/decoy semantics remain less "
                "certain without execution evidence."
            ),
            "- Analysis success does not mean original source text, names, or formatting were reconstructed.",
            (
                "- A client-shipped interpreter and data remain inspectable; this tool measures cost rather than "
                "claiming universal deobfuscation."
            ),
        ]
    )
    return "\n".join(lines) + "\n"
