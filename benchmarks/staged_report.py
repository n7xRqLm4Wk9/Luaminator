from __future__ import annotations

from typing import Any


def _pct(value: Any) -> str:
    return "n/a" if value is None else f"{float(value):.1f}%"


def render_staged_markdown(result: dict[str, Any]) -> str:
    budget = result["budget"]
    tamper = result["tamper"]["summary"]
    lines = [
        f"# Lurith {result['release']} — staged VM semantic VM diversification",
        "",
        f"**Status:** `{result['status']}`  ",
        f"**Family:** `{result['target']['family']}`  ",
        f"**Engine:** `{result['target']['engine_fingerprint_sha256']}`",
        "",
        "## Design",
        "",
        result["target"]["design"],
        "",
        (
            "This is an actual interpreter-organization change: binary opcode handlers no longer embed their "
            "arithmetic/comparison operation. They route through one grouped ALU, while fetch and execute are "
            "represented as separate bounded states. IR semantics, bytecode operands, records, wrappers, and "
            "integrity schedules remain shared."
        ),
        "",
        "## Structural recovery",
        "",
        (
            "| Seed | Auto used meanings | Staged used meanings | Auto all handlers | Staged all handlers | "
            "Canonical changed |"
        ),
        "|---:|---:|---:|---:|---:|---:|",
    ]
    for record in result["structural"]:
        auto = record["auto"]["scores"]
        staged = record["staged"]["scores"]
        lines.append(
            f"| {record['seed']} | {_pct(auto['used_opcode_meanings'] * 100)} | "
            f"{_pct(staged['used_opcode_meanings'] * 100)} | {_pct(auto['all_handler_meanings'] * 100)} | "
            f"{_pct(staged['all_handler_meanings'] * 100)} | "
            f"{'yes' if record['canonical_fingerprint_changed'] else 'no'} |"
        )

    lines.extend(
        [
            "",
            "## Matched-profile performance",
            "",
            (
                "The matched auto seeds already use bucket dispatch, packed code, and Fletcher integrity. The delta "
                "therefore isolates staged execution/ALU organization rather than packing or dispatcher selection."
            ),
            "",
            "| Seed | Runtime | Auto ms | Staged ms | Runtime delta | Auto bytes | Staged bytes | Size delta |",
            "|---:|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for record in result["performance"]:
        lines.append(
            f"| {record['seed']} | {record['dialect']} | {record['auto_runtime_ms']:.3f} | "
            f"{record['staged_runtime_ms']:.3f} | {_pct(record['runtime_delta_percent'])} | "
            f"{record['auto_bytes']} | {record['staged_bytes']} | {_pct(record['output_delta_percent'])} |"
        )

    differential = result["differential"]
    lines.extend(
        [
            "",
            "## Correctness and tamper",
            "",
            f"- staged differential checks: **{differential['passed']}/{differential['total']}**",
            f"- staged tamper framework status: **{tamper['status']}**",
            f"- staged applicable mutation cells: **{tamper['total']['measured']}**",
            f"- staged explicit detections: **{tamper['total']['correctly detected/rejected']}**",
            f"- staged benign false positives: **{tamper['total']['false_positives']}**",
            f"- staged integrity-enabled weak cells: **{tamper['integrity_enabled_weak_boundary_count']}**",
            "",
            "## Acceptance budget",
            "",
            "| Metric | Limit | Observed | Pass |",
            "|---|---:|---:|---:|",
        ]
    )
    labels = {
        "max_runtime_increase_percent": "Maximum runtime increase",
        "max_output_increase_percent": "Maximum output increase",
        "max_used_opcode_recovery": "Maximum used-opcode recovery",
        "max_all_handler_recovery": "Maximum all-handler recovery",
        "differential_failures": "Differential failures",
        "benign_false_positives": "Benign false positives",
    }
    limits = budget["limits"]
    observed = budget["observed"]
    pairs = (
        ("max_runtime_increase_percent", "max_runtime_increase_percent", True),
        ("max_output_increase_percent", "max_output_increase_percent", True),
        ("max_used_opcode_recovery", "max_used_opcode_recovery", False),
        ("max_all_handler_recovery", "max_all_handler_recovery", False),
        ("required_differential_failures", "differential_failures", False),
        ("required_benign_false_positives", "benign_false_positives", False),
    )
    for limit_name, observed_name, percentage in pairs:
        limit = limits[limit_name]
        value = observed[observed_name]
        if percentage:
            limit_text, value_text = _pct(limit), _pct(value)
        elif "recovery" in observed_name:
            limit_text, value_text = _pct(limit * 100), _pct(value * 100)
        else:
            limit_text, value_text = str(limit), str(value)
        lines.append(f"| {labels[observed_name]} | {limit_text} | {value_text} | {'yes' if value <= limit else 'no'} |")

    lines.extend(
        [
            "",
            "## Limitations",
            "",
            (
                "- The frozen structural analyzer can still recover packing, records, constants, code words, "
                "instruction boundaries, blocks, and edges."
            ),
            (
                "- Staged outputs still normalize to one staged canonical form across seeds; the gain is a second "
                "interpreter organization and lower semantic handler recovery, not prevention of analysis."
            ),
            (
                "- The grouped ALU can be recovered by a more advanced interprocedural analyzer; staged VM measures "
                "increased analysis work, not impossibility."
            ),
            (
                "- The staged family is limited to high and very-high because its structure and cost are "
                "inappropriate for lower levels."
            ),
        ]
    )
    return "\n".join(lines) + "\n"
