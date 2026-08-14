from __future__ import annotations

import json
from typing import Any


def _value(value: Any) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.4f}"
    if isinstance(value, (dict, list)):
        text = json.dumps(value, sort_keys=True)
        return text if len(text) <= 100 else text[:97] + "..."
    return str(value)


def render_release_markdown(result: dict[str, Any]) -> str:
    lines = [
        f"# Lurith {result['release']} release gate report",
        "",
        f"**Status:** `{result['status']}`  ",
        f"**Baseline:** `{result['baseline_release']}`  ",
        f"**Passed gates:** `{result['passed_gates']}`  ",
        f"**Failed gates:** `{result['failed_gates']}`  ",
        f"**Candidate engine:** `{result['candidate_engine_fingerprint']}`",
        "",
        (
            "No gate uses a combined obfuscation score. Each threshold, baseline, candidate value, delta, "
            "subsystem, and evidence file is reported separately."
        ),
        "",
        "| Gate | Subsystem | Metric | Threshold | Baseline | Candidate | Delta | Pass | Evidence |",
        "|---|---|---|---|---:|---:|---:|---:|---|",
    ]
    for gate in result["gates"]:
        lines.append(
            f"| `{gate['gate_id']}` | {gate['subsystem']} | {gate['metric']} | {gate['threshold']} | "
            f"{_value(gate['baseline'])} | {_value(gate['candidate'])} | {_value(gate['delta'])} | "
            f"{'yes' if gate['passed'] else '**NO**'} | `{gate['evidence']}` |"
        )
    failures = [gate for gate in result["gates"] if not gate["passed"]]
    lines.extend(["", "## Failures", ""])
    if failures:
        for gate in failures:
            lines.append(
                f"- `{gate['gate_id']}` failed: candidate `{_value(gate['candidate'])}`; "
                f"threshold `{gate['threshold']}`."
            )
    else:
        lines.append("No release gate failed.")
    lines.extend(
        [
            "",
            "## Release policy",
            "",
            "- Correctness and compatibility failures are blocking.",
            "- A crash never counts as tamper detection.",
            "- Short-case timing noise is not a release gate; the sustained workload is.",
            "- Runtime and memory comparisons require identical runtime binary hashes.",
            "- Structural and audit recovery are reported as individual features.",
            "- The complexity audit freezes evidence-poor cosmetic expansion.",
            "- Version 4.2.3 is published only when every gate passes after the version bump.",
        ]
    )
    return "\n".join(lines) + "\n"
