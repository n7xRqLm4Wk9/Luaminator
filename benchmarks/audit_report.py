from __future__ import annotations

from typing import Any


def _pct(value: Any) -> str:
    return "n/a" if value is None else f"{float(value) * 100:.1f}%"


def _number(value: Any, digits: int = 3) -> str:
    return "n/a" if value is None else f"{float(value):.{digits}f}"


def render_audit_markdown(result: dict[str, Any], comparison: dict[str, Any] | None = None) -> str:
    features = result["features"]
    direct = result["direct_corpus"]
    final = result["final_corpus"]
    lines = [
        f"# Lurith {result['release']} — output leakage audit",
        "",
        f"**Status:** `{result['status']}`  ",
        f"**Engine:** `{result['target']['engine_fingerprint_sha256']}`  ",
        f"**Samples:** `{result['target']['sample_count']}`",
        "",
        "This report contains feature measurements, not an aggregate obfuscation score.",
        "",
        "## Feature-level recovery",
        "",
        "| Feature | Current | Reference/context |",
        "|---|---:|---:|",
    ]

    def feature_row(label: str, value: Any, context: str) -> None:
        lines.append(f"| {label} | {_pct(value)} | {context} |")

    feature_row("Dispatcher shape recovery", features["dispatcher_variance"]["direct_recovery_rate"], "direct VM")
    feature_row(
        "Used opcode meaning recovery",
        features["opcode_recovery"]["used_mean"],
        "Structure baseline: " + _pct(features["opcode_recovery"]["structure_baseline_used_mean"]),
    )
    feature_row(
        "All handler meaning recovery",
        features["opcode_recovery"]["all_handlers_mean"],
        "Structure baseline: " + _pct(features["opcode_recovery"]["structure_baseline_all_handlers_mean"]),
    )
    feature_row("Direct constant record recovery", features["constant_recovery"]["direct_record_mean"], "direct VM")
    feature_row(
        "Final straightforward fixed constants",
        features["constant_recovery"]["final_straightforward_fixed_rate"],
        "Constant benchmark targets",
    )
    feature_row("Record-field role recovery", features["metadata_recovery"]["record_roles_mean"], "direct VM")
    feature_row(
        "Bootstrap shape recovery",
        features["bootstrap_similarity"]["bootstrap_shape_recovery"],
        "direct VM",
    )
    feature_row(
        "Instruction boundaries",
        features["instruction_pattern_similarity"]["instruction_boundary_recovery"],
        "direct VM",
    )
    feature_row(
        "Control-flow edges",
        features["instruction_pattern_similarity"]["control_flow_recovery"],
        "direct VM",
    )

    lines.extend(
        [
            "",
            "## Similarity and repeated fingerprints",
            "",
            "| Measurement | Direct VM | Final output |",
            "|---|---:|---:|",
        ]
    )

    def corpus_row(label: str, key: str, percentage: bool = False) -> None:
        left, right = direct[key], final[key]
        lines.append(f"| {label} | {_pct(left) if percentage else left} | {_pct(right) if percentage else right} |")

    corpus_row("Samples", "samples")
    corpus_row("Normalized token fingerprints", "normalized_fingerprints")
    corpus_row("Feature fingerprints", "profile_feature_fingerprints")
    corpus_row("Repeated feature groups", "repeated_profile_fingerprint_groups")
    corpus_row("Mean token-shingle similarity", "mean_token_shingle_similarity", True)
    corpus_row("Maximum token-shingle similarity", "maximum_token_shingle_similarity", True)
    corpus_row("Mean exact identifier overlap", "mean_identifier_overlap", True)
    corpus_row("Maximum exact identifier overlap", "maximum_identifier_overlap", True)
    corpus_row("Canonical instruction fingerprints", "canonical_instruction_fingerprints")

    lines.extend(
        [
            "",
            "## Bootstrap similarity",
            "",
            f"- mean normalized prefix similarity: **{_pct(features['bootstrap_similarity']['mean'])}**",
            f"- maximum normalized prefix similarity: **{_pct(features['bootstrap_similarity']['maximum'])}**",
            "",
            "## Dispatcher and packing distributions",
            "",
            f"- direct dispatchers: `{dict(direct['dispatcher_distribution'])}`",
            f"- final dispatchers: `{dict(final['dispatcher_distribution'])}`",
            f"- direct packing: `{dict(direct['packing_distribution'])}`",
            f"- final packing: `{dict(final['packing_distribution'])}`",
            "",
            "## Analysis cost",
            "",
            f"- direct mean: **{_number(features['analysis_cost']['direct_mean_ms'])} ms**",
            f"- direct maximum: **{_number(features['analysis_cost']['direct_maximum_ms'])} ms**",
            "",
            "## Findings",
            "",
            "### High leakage",
        ]
    )
    lines.extend(f"- {finding}" for finding in result["findings"]["high_leakage"])
    lines.extend(["", "### Reduced leakage"])
    lines.extend(f"- {finding}" for finding in result["findings"]["reduced_leakage"])
    lines.extend(["", "### Fingerprint warning", "", result["findings"]["fingerprint_warning"]])
    if comparison is not None:
        lines.extend(
            [
                "",
                "## Baseline comparison",
                "",
                "| Feature | Baseline | Candidate | Delta |",
                "|---|---:|---:|---:|",
            ]
        )
        for cell in comparison["cells"]:
            lines.append(
                f"| {cell['feature']} | {_pct(cell['baseline'])} | {_pct(cell['candidate'])} | {_pct(cell['delta'])} |"
            )
    lines.extend(
        [
            "",
            "## Limits",
            "",
            "- Token similarity does not prove semantic equivalence or deobfuscation.",
            (
                "- Final minification/literal protection can block the direct structural parser while leaving "
                "other fingerprints."
            ),
            "- Exact identifier overlap excludes semantic similarity between renamed variables.",
            "- Client-shipped interpreters remain inspectable; these metrics describe leakage and cost.",
        ]
    )
    return "\n".join(lines) + "\n"
