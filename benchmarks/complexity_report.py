from __future__ import annotations

from typing import Any


def render_complexity_markdown(result: dict[str, Any]) -> str:
    production = result["production"]
    harness = result["harness"]
    lines = [
        f"# Lurith {result['release']} — complexity audit",
        "",
        f"**Engine:** `{result['engine_fingerprint_sha256']}`  ",
        f"**Audit:** `{result['audit_sha256']}`",
        "",
        "## Inventory",
        "",
        "| Area | Files | Lines | Code lines | Functions | Classes/branches |",
        "|---|---:|---:|---:|---:|---:|",
        (
            f"| Production | {production['files']} | {production['lines']} | {production['code_lines']} | "
            f"{production['functions']} | {production['classes']} / {production['branches']} |"
        ),
        (
            f"| Measurement harness | {harness['files']} | {harness['lines']} | {harness['code_lines']} | "
            f"{harness['functions']} | n/a |"
        ),
        "",
        "## Largest production modules",
        "",
        "| Module | Lines | Functions | Classes | Branches |",
        "|---|---:|---:|---:|---:|",
    ]
    for metric in production["largest_modules"]:
        lines.append(
            f"| `{metric['path']}` | {metric['lines']} | {metric['functions']} | "
            f"{metric['classes']} | {metric['branches']} |"
        )

    lines.extend(
        [
            "",
            "## Significant subsystems",
            "",
            "| Subsystem | Protects | Addresses | Measured benefit | Cost | Decision | Limitation |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for subsystem in result["subsystems"]:
        lines.append(
            f"| {subsystem['subsystem']} | {subsystem['protects']} | {subsystem['attacks_or_failures']} | "
            f"{subsystem['measured_benefit']} | {subsystem['cost']} | **{subsystem['decision']}** | "
            f"{subsystem['limitation']} |"
        )

    configuration = result["configuration_usage"]
    lines.extend(
        [
            "",
            "## Configuration reachability",
            "",
            f"- unused `ObfuscationConfig` fields: `{configuration['unused_obfuscation_fields']}`",
            f"- unused `VmProfile` fields: `{configuration['unused_profile_fields']}`",
            "",
            "## Instruction reachability scan",
            "",
            f"- schema instructions: **{result['instruction_reachability']['schema_instructions']}**",
            f"- statically found emitters: **{result['instruction_reachability']['statically_emitted']}**",
            (f"- not found by simple static scan: `{result['instruction_reachability']['not_found_in_emitter_scan']}`"),
            f"- unknown emitted names: `{result['instruction_reachability']['unknown_emitted_names']}`",
            f"- note: {result['instruction_reachability']['note']}",
            "",
            "## Duplicate function bodies",
            "",
        ]
    )
    if result["duplicate_function_bodies"]:
        for group in result["duplicate_function_bodies"]:
            lines.append(f"- `{group['sha256'][:12]}`: {', '.join(group['functions'])}")
    else:
        lines.append("No exact multi-statement production function-body duplicates remain.")

    lines.extend(["", "## Tests coupled to implementation layout", ""])
    if result["implementation_test_patterns"]:
        for finding in result["implementation_test_patterns"]:
            lines.append(f"- `{finding['path']}`: {finding['pattern']}")
    else:
        lines.append("No remaining test matches the source-line/file-layout/private-symbol patterns audited here.")

    lines.extend(["", "## Consolidations and removals", ""])
    for change in result["changes"]:
        lines.extend(
            [
                f"### {change['change']}",
                "",
                f"- before: {change['before']}",
                f"- after: {change['after']}",
                f"- behavior evidence: {change['behavior_evidence']}",
                "",
            ]
        )

    lines.extend(["## Decisions", ""])
    for category, decisions in result["decisions"].items():
        lines.append(f"### {category.replace('_', ' ').title()}")
        lines.extend(f"- {decision}" for decision in decisions)
        lines.append("")

    lines.extend(
        [
            "## Conclusion",
            "",
            (
                "The main complexity is justified by correctness validation, materially different inline/staged "
                "execution, integrity evidence, and service boundaries. Cosmetic polymorphism remains frozen: "
                "Structural and audit benchmarks showed that more names, affine encodings, record shuffles, "
                "bootstrap variants, or "
                "checksum formulas would not justify additional branches. Packing already moved to explicit-only. "
                "Release gates must treat this inventory as the candidate surface, not add late mechanisms."
            ),
        ]
    )
    return "\n".join(lines) + "\n"
