from __future__ import annotations


def render_metamorphic_markdown(result: dict) -> str:
    summary = result["summary"]
    lines = [
        f"# Lurith {result['release']} — metamorphic and differential benchmark",
        "",
        f"**Status:** `{summary['status']}`  ",
        f"**Engine:** `{result['target']['engine_fingerprint_sha256']}`  ",
        f"**Corpus:** `{result['target']['corpus_fingerprint_sha256']}`",
        "",
        "## Coverage",
        "",
        f"- semantic case families: **{summary['cases']}**",
        f"- VM/config profiles: **{summary['profiles']}**",
        f"- original metamorphic groups: **{summary['original_variant_groups']}**",
        f"- original equivalence failures: **{summary['original_equivalence_failures']}**",
        f"- obfuscated runtime checks: **{summary['passed']}/{summary['checks']}**",
        f"- transformation failures: **{summary['transformation_failures']}**",
        "",
        "## Every profile",
        "",
        "| Profile | Checks | Passed | Failed | Transform failures | Mean expansion |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for profile, values in summary["by_profile"].items():
        lines.append(
            f"| {profile} | {values['checks']} | {values['passed']} | {values['failed']} | "
            f"{values['transformation_failures']} | {values['mean_expansion']:.2f}× |"
        )
    lines.extend(
        [
            "",
            "## Semantic categories",
            "",
            "| Category | Checks | Passed | Failed |",
            "|---|---:|---:|---:|",
        ]
    )
    for category, values in summary["by_category"].items():
        lines.append(f"| {category} | {values['checks']} | {values['passed']} | {values['failed']} |")
    lines.extend(["", "## Regression policy", "", summary["policy"], ""])
    if summary["regression_cases"]:
        lines.extend(
            [
                "## Discovered failures",
                "",
                "| Case | Dialect | Variant | Profile | Failure |",
                "|---|---|---:|---|---|",
            ]
        )
        for failure in summary["regression_cases"]:
            lines.append(
                f"| {failure['case_id']} | {failure['dialect']} | {failure['variant']} | "
                f"{failure['profile_id']} | `{failure['failure']['type']}` |"
            )
    else:
        lines.extend(["No semantic bug was discovered in this fixed run.", ""])
    lines.extend(
        [
            "## Included semantics",
            "",
            (
                "Closures, nested scopes/functions, upvalues, varargs, fixed/multiple returns, tail calls, recursion, "
                "coroutines, metamethods, tables, methods, evaluation order, numeric edge cases, string escapes/large "
                "strings, loops, breaks, repeat, forced VM functions, compatibility macros, Luau types, compound "
                "assignment, and continue."
            ),
            "",
            "## Limits",
            "",
            "- Fixed equivalence variants are deterministic regressions, not proof over all Lua programs.",
            "- Coroutine functions remain native where VM boundary yielding is unsupported.",
            (
                "- Automatic mode is expected to leave unsupported closures/recursion native rather than "
                "approximating them."
            ),
        ]
    )
    return "\n".join(lines) + "\n"
