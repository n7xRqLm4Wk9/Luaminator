from __future__ import annotations

from typing import Any


def _pct(value: Any) -> str:
    return "n/a" if value is None else f"{float(value) * 100:.1f}%"


def render_constant_markdown(result: dict[str, Any], comparison: dict[str, Any] | None = None) -> str:
    summary = result["summary"]
    lines = [
        f"# Lurith {result['release']} — constant and data recovery benchmark",
        "",
        f"**Status:** `{summary['status']}`  ",
        f"**Engine:** `{result['target']['engine_fingerprint_sha256']}`  ",
        f"**Scenarios:** `{summary['scenario_count']}`  ",
        f"**Targets per scenario:** `{summary['target_count']}`",
        "",
        "## Recovery path",
        "",
        "```text",
        "source value → function-VM constant record → final emitted representation → runtime value",
        "```",
        "",
        (
            "The straightforward scanner decodes ordinary Lua string literals and numeric tokens. It does not "
            "execute the literal VM or fold arbitrary generated arithmetic. Runtime execution is compared with "
            "the original under both Lua 5.1 and Luau."
        ),
        "",
        "| Layer | Recovery rate |",
        "|---|---:|",
        f"| Direct function-VM output | {_pct(summary['direct_vm_recovery_rate'])} |",
        f"| Final straightforward literals/tokens | {_pct(summary['final_straightforward_recovery_rate'])} |",
        "",
        "## Final recovery by category",
        "",
        "| Category | Recovered | Targets | Rate |",
        "|---|---:|---:|---:|",
    ]
    for category, values in summary["by_category"].items():
        lines.append(f"| {category} | {values['recovered']} | {values['targets']} | {_pct(values['rate'])} |")
    lines.extend(
        [
            "",
            "## Every scenario",
            "",
            "| Scenario | Config | Family | Output bytes | Compile ms | Lua | Luau | Recovered targets |",
            "|---|---|---|---:|---:|---:|---:|---:|",
        ]
    )
    for record in result["scenarios"]:
        recovered = sum(scan["recovered"] for scan in record["final_scan"])
        lines.append(
            f"| {record['scenario_id']} | {record['config']} | {record['vm_family']} | "
            f"{record['output_bytes']} | {record['compile_ms']:.2f} | "
            f"{'pass' if record['runtime']['lua51']['passed'] else 'fail'} | "
            f"{'pass' if record['runtime']['luau']['passed'] else 'fail'} | {recovered}/{len(record['final_scan'])} |"
        )
    lines.extend(["", "## Finding", "", summary["finding"]])
    if comparison is not None:
        lines.extend(
            [
                "",
                "## Candidate comparison",
                "",
                f"- baseline straightforward rate: **{_pct(comparison['baseline_rate'])}**",
                f"- candidate straightforward rate: **{_pct(comparison['candidate_rate'])}**",
                f"- improved cells: **{comparison['improved_cells']}**",
                f"- regressed cells: **{comparison['regressed_cells']}**",
            ]
        )
    lines.extend(
        [
            "",
            "## Limits",
            "",
            "- Absence from straightforward tokens is not cryptographic secrecy; shipped decoders can be emulated.",
            "- Runtime recovery is necessarily 100% for values the client must use.",
            "- The scanner measures direct extraction cost, not every possible symbolic-execution technique.",
        ]
    )
    return "\n".join(lines) + "\n"
