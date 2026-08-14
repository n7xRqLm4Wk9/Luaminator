from __future__ import annotations


def _pct(value: float) -> str:
    return f"{value:.1f}%"


def render_packing_markdown(result: dict) -> str:
    variants = {variant["representation"]: variant for variant in result["variants"]}
    table = variants["table"]
    packed = variants["packed"]
    comparison = result["comparison"]
    lines = [
        f"# Lurith {result['release']} — packing and decoding benchmark",
        "",
        f"**Status:** `{result['status']}`  ",
        f"**Engine:** `{result['target']['engine_fingerprint_sha256']}`",
        "",
        result["target"]["matched_profile_note"],
        "",
        "## Representation size",
        "",
        "| Representation | Direct VM bytes | Final bytes | Code words | Packed bytes | Compile ms |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for variant in (table, packed):
        lines.append(
            f"| {variant['representation']} | {variant['direct_source_bytes']} | "
            f"{variant['final_output_bytes']} | {variant['code_words']} | "
            f"{variant['packed_blob_bytes']} | {variant['compile_ms']:.2f} |"
        )
    lines.extend(
        [
            "",
            f"- packed direct-source delta: **{_pct(comparison['direct_source_delta_percent'])}**",
            f"- packed final-output delta: **{_pct(comparison['final_output_delta_percent'])}**",
            f"- packed compile delta: **{_pct(comparison['compile_delta_percent'])}**",
            "",
            "## First call, repeated calls, wall time, and memory",
            "",
            "| Runtime | First-call delta | Repeated-call delta | Wall delta | Peak RSS delta |",
            "|---|---:|---:|---:|---:|",
        ]
    )
    for dialect, values in comparison["runtime"].items():
        lines.append(
            f"| {dialect} | {_pct(values['first_call_delta_percent'])} | "
            f"{_pct(values['repeated_call_delta_percent'])} | {_pct(values['wall_delta_percent'])} | "
            f"{_pct(values['memory_delta_percent'])} |"
        )
    lines.extend(
        [
            "",
            "## Lazy decoding and cache behavior",
            "",
            "| Representation | Runtime | 41 calls | Never called |",
            "|---|---|---:|---:|",
        ]
    )
    for variant in (table, packed):
        for dialect, counts in variant["decode_counts"].items():
            lines.append(
                f"| {variant['representation']} | {dialect} | {counts['called_41_times']} | {counts['never_called']} |"
            )
    lines.extend(
        [
            "",
            (
                "Packed code must decode exactly once when first used and zero times when its function is never "
                "called. The decoded table replaces the blob in the program record; later calls reuse it."
            ),
            "",
            "## Structural recovery",
            "",
            f"- table packing classification: `{table['structural']['packing_recovered']}`",
            f"- packed classification: `{packed['structural']['packing_recovered']}`",
            f"- table recovered boundaries: `{table['structural']['instruction_boundaries_recovered']}`",
            f"- packed recovered boundaries: `{packed['structural']['instruction_boundaries_recovered']}`",
            "",
            (
                "Packing currently changes representation, size, and first-use work but does not stop the frozen "
                "structural analyzer from recovering code words or instruction boundaries."
            ),
        ]
    )
    return "\n".join(lines) + "\n"
