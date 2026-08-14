from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any

from lurith.config import ObfuscationConfig
from lurith.vm_profile import VmProfile
from lurith.vm_schema import ALL_INSTRUCTIONS


@dataclass(frozen=True, slots=True)
class ModuleMetric:
    path: str
    lines: int
    code_lines: int
    functions: int
    classes: int
    branches: int


@dataclass(frozen=True, slots=True)
class SubsystemAudit:
    subsystem: str
    files: tuple[str, ...]
    protects: str
    attacks_or_failures: str
    measured_benefit: str
    cost: str
    decision: str
    limitation: str


SUBSYSTEMS = (
    SubsystemAudit(
        "offline parser gate",
        ("lurith/syntax.py", "scripts/bake_tree_sitter.py"),
        "Syntax correctness and deterministic parser availability.",
        "Invalid input, missing/corrupted grammars, silent fallback.",
        "Both grammars are hash-checked; all correctness tooling depends on blocking parse.",
        "Two baked binaries and startup fixtures.",
        "retain",
        "Parser correctness does not prove transformation semantics.",
    ),
    SubsystemAudit(
        "macro and VM-family policy",
        ("lurith/macros.py", "lurith/vm_family.py"),
        "Explicit safe source policy and predictable existing VM structures.",
        "Silent unsupported macro behavior and invalid family combinations.",
        "750/750 metamorphic checks include macros and all 15 profiles.",
        "One parser-backed expansion pass and persistent Discord selection.",
        "retain",
        "Compatibility subset is intentionally not full Luraph behavior.",
    ),
    SubsystemAudit(
        "scope/literal/native transforms",
        ("lurith/scope.py", "lurith/vm.py", "lurith/native_flow.py"),
        "Name/literal concealment and bounded native-flow variation.",
        "Straightforward source reading and stable native statement layout.",
        "Final fixed constants recover at 0% by straightforward scan; final parser recovery 13%.",
        "Output expansion and source-level runtime decoder.",
        "retain",
        "The output audit still finds 50.5% mean final token similarity.",
    ),
    SubsystemAudit(
        "IR lowering/schema/validation",
        ("lurith/vm_lowering.py", "lurith/ir.py", "lurith/vm_schema.py", "lurith/vm_validate.py"),
        "Semantic correctness and explicit VM instruction contracts.",
        "Unsupported constructs, malformed operands, invalid stack/control flow.",
        "187+ unit tests, 750 metamorphic checks, 55/55 differential, 400/400 fuzz.",
        "Largest compiler subsystem and conservative feature limits.",
        "retain",
        "Capturing closures, coroutine VM yielding, and unrestricted result lists remain unsupported.",
    ),
    SubsystemAudit(
        "inline/staged runtime",
        ("lurith/vm_runtime.py", "lurith/vm_profile.py"),
        "Two materially different interpreter organizations.",
        "Cheap inline semantic handler labeling and one canonical runtime organization.",
        "Staged used-opcode recovery 64.7% versus 94.1%; matched cost <=12.23%.",
        "Largest emission module; staged adds grouped ALU and state checks.",
        "retain",
        "Staged still normalizes to one staged form and remains interprocedurally recoverable.",
    ),
    SubsystemAudit(
        "integrity and semantic invariants",
        ("lurith/vm_integrity.py", "lurith/vm_bootstrap.py", "lurith/vm_runtime.py"),
        "Program identity/data checks and selected execution-state consistency.",
        "Record/code/constant tampering, missing handles, frame/stack corruption.",
        "The integrity benchmark reduced enabled weak cells 26->6; the tamper benchmark attributes each detector.",
        "Runtime checks, record metadata, output size, once/sampled windows.",
        "retain",
        "Six post-verification windows remain; verifier can be patched with shipped code.",
    ),
    SubsystemAudit(
        "polymorphic encodings/layouts",
        ("lurith/vm_profile.py", "lurith/vm_bootstrap.py"),
        "Raw representation variance against basic pattern matching.",
        "One fixed record, opcode, register, stack, bootstrap, and naming layout.",
        "Raw high outputs vary, but the structural analyzer normalizes names/layout/affine encodings cheaply.",
        "Profile fields, mirrored emission paths, diversity tests.",
        "retain but freeze expansion",
        "Structural and audit evidence does not justify adding more cosmetic variants.",
    ),
    SubsystemAudit(
        "packing",
        ("lurith/vm_packing.py", "lurith/vm_runtime.py"),
        "Optional explicit code representation and one-time decode cache.",
        "Obvious numeric table representation.",
        "The packing benchmark found no structural benefit and unfavorable size/first-use cost.",
        "Decoder, cache branch, tests, explicit family surface.",
        "explicit-only; removed from auto/staged",
        "Explicit packed output remains larger/slower than matched table code.",
    ),
    SubsystemAudit(
        "candidate cost model",
        ("lurith/candidate_analysis.py",),
        "Avoid VM placement in low-value or expensive functions.",
        "Unbounded performance overhead from automatic virtualization.",
        "Hot annotation and config thresholds retained across all correctness matrices.",
        "Heuristic scores are not runtime profiling.",
        "retain",
        "Cost estimates remain approximate and profile-dependent.",
    ),
    SubsystemAudit(
        "resource isolation and bot policy",
        ("lurith/isolation.py", "bot.py", "lurith/safe_fetch.py"),
        "Service availability, DM-only privacy, URL/process/resource boundaries.",
        "Guild leakage, SSRF, hangs, memory/CPU abuse, persistent access abuse.",
        "DM, isolation, URL, owner/store, and limit tests pass.",
        "Multiprocessing and deployment configuration.",
        "retain",
        "OS resource enforcement varies by host; parent timeout remains fallback.",
    ),
    SubsystemAudit(
        "measurement harnesses",
        ("benchmarks/", "benchmark_suite.py", "tamper_benchmark.py", "structural_analyzer.py"),
        "Evidence and regression visibility rather than runtime protection.",
        "Looks-stronger changes, hidden aggregate regressions, crash-as-detection claims.",
        "The benchmark suite produces machine/human reports and immutable locks.",
        "Substantial non-production code and stored evidence.",
        "retain; exclude generated runs from deploy",
        "Harness assumptions must evolve as interpreter structures change.",
    ),
)


def _metric(path: Path, root: Path) -> ModuleMetric:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    return ModuleMetric(
        path=path.relative_to(root).as_posix(),
        lines=len(source.splitlines()),
        code_lines=sum(bool(line.strip()) and not line.lstrip().startswith("#") for line in source.splitlines()),
        functions=sum(isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) for node in ast.walk(tree)),
        classes=sum(isinstance(node, ast.ClassDef) for node in ast.walk(tree)),
        branches=sum(isinstance(node, ast.If | ast.For | ast.While | ast.Try | ast.Match) for node in ast.walk(tree)),
    )


def _attribute_usage(root: Path, names: set[str]) -> dict[str, int]:
    counts = {name: 0 for name in names}
    paths = list((root / "lurith").glob("*.py")) + [root / "bot.py", root / "cli.py"]
    for path in paths:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in counts:
                counts[node.attr] += 1
    return counts


def _duplicate_functions(paths: list[Path], root: Path) -> list[dict[str, Any]]:
    groups: dict[str, list[str]] = {}
    for path in paths:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) or len(node.body) < 2:
                continue
            normalized = ast.dump(ast.Module(body=node.body, type_ignores=[]), include_attributes=False)
            digest = hashlib.sha256(normalized.encode()).hexdigest()
            groups.setdefault(digest, []).append(f"{path.relative_to(root).as_posix()}:{node.name}")
    return [
        {"sha256": digest, "functions": functions} for digest, functions in sorted(groups.items()) if len(functions) > 1
    ]


def _implementation_test_patterns(root: Path) -> list[dict[str, Any]]:
    patterns = {
        "source-line-count": re.compile(r"read_text\([^)]*\).*splitlines"),
        "module-file-layout": re.compile(r"(?:facade|module|runtime|lowering|integrity)\.__file__|hasattr\("),
        "private-symbol-contract": re.compile(r"assertIs\([^\n]*_[A-Za-z]"),
    }
    findings = []
    for path in sorted((root / "tests").glob("test_*.py")):
        source = path.read_text(encoding="utf-8")
        for name, pattern in patterns.items():
            if pattern.search(source):
                findings.append({"path": path.relative_to(root).as_posix(), "pattern": name})
    return findings


def _instruction_reachability(root: Path) -> dict[str, Any]:
    sources = "\n".join(
        (root / "lurith" / name).read_text(encoding="utf-8") for name in ("vm_lowering.py", "vm_optimize.py")
    )
    emitted = set(re.findall(r'(?:emit|Instruction)\(\s*["\']([A-Z0-9_]+)', sources))
    schema = set(ALL_INSTRUCTIONS)
    return {
        "schema_instructions": len(schema),
        "statically_emitted": len(emitted & schema),
        "not_found_in_emitter_scan": sorted(schema - emitted),
        "unknown_emitted_names": sorted(emitted - schema),
        "note": "Dynamic binary-opcode emission is supplemented by shared schema/construct/runtime tests.",
    }


def run_complexity_audit(root: Path) -> dict[str, Any]:
    production_paths = sorted((root / "lurith").glob("*.py")) + [root / "bot.py", root / "cli.py"]
    harness_paths = (
        sorted((root / "benchmarks").glob("*.py"))
        + sorted(root.glob("*_benchmark.py"))
        + [root / "benchmark_suite.py", root / "release_check.py", root / "release_gate.py"]
    )
    production_metrics = [_metric(path, root) for path in production_paths]
    harness_metrics = [_metric(path, root) for path in harness_paths]
    config_names = {field.name for field in fields(ObfuscationConfig)}
    profile_names = {field.name for field in fields(VmProfile)}
    config_usage = _attribute_usage(root, config_names)
    profile_usage = _attribute_usage(root, profile_names)
    result = {
        "schema_version": 1,
        "suite": "complexity",
        "production": {
            "files": len(production_metrics),
            "lines": sum(metric.lines for metric in production_metrics),
            "code_lines": sum(metric.code_lines for metric in production_metrics),
            "functions": sum(metric.functions for metric in production_metrics),
            "classes": sum(metric.classes for metric in production_metrics),
            "branches": sum(metric.branches for metric in production_metrics),
            "largest_modules": [
                asdict(metric) for metric in sorted(production_metrics, key=lambda item: item.lines, reverse=True)[:10]
            ],
        },
        "harness": {
            "files": len(harness_metrics),
            "lines": sum(metric.lines for metric in harness_metrics),
            "code_lines": sum(metric.code_lines for metric in harness_metrics),
            "functions": sum(metric.functions for metric in harness_metrics),
        },
        "configuration_usage": {
            "obfuscation_config": config_usage,
            "vm_profile": profile_usage,
            "unused_obfuscation_fields": sorted(name for name, count in config_usage.items() if count == 0),
            "unused_profile_fields": sorted(name for name, count in profile_usage.items() if count == 0),
        },
        "duplicate_function_bodies": _duplicate_functions(production_paths, root),
        "implementation_test_patterns": _implementation_test_patterns(root),
        "instruction_reachability": _instruction_reachability(root),
        "subsystems": [asdict(subsystem) for subsystem in SUBSYSTEMS],
        "changes": [
            {
                "change": "atomic JSON persistence helper",
                "before": "four duplicated parent/tmp/dump/replace implementations",
                "after": "one _atomic_write_json helper used by all stores",
                "behavior_evidence": "persistent config/family/cooldown/blacklist/usage tests",
            },
            {
                "change": "shared CST traversal and parameter extraction",
                "before": "three identical _walk generators and two identical parameter-node extractors",
                "after": "native flow, scope analysis, and VM lowering share vm_common helpers",
                "behavior_evidence": "scope, native-flow, construct, Lua/Luau differential, and metamorphic tests",
            },
            {
                "change": "remove implementation-only module-layout tests",
                "before": "two tests asserted source line count, private names, hasattr, and file separation",
                "after": (
                    "behavior suites remain for lowering, integrity, runtime, pipeline, differential, "
                    "and tamper contracts"
                ),
                "behavior_evidence": "full unit/metamorphic/differential matrices",
            },
            {
                "change": "packing default removal",
                "before": "random high/very-high and staged packing",
                "after": "explicit packed family only",
                "behavior_evidence": "+7.12% size, +54.63%/+26.22% first-use, zero structural benefit",
            },
        ],
        "decisions": {
            "remove_now": [
                "duplicated atomic JSON write implementations",
                "duplicated CST traversal and parameter extraction helpers",
                "tests that asserted internal file/line/private-symbol layout",
            ],
            "retain_with_evidence": [
                "semantic validation and conservative VM lowering",
                "inline plus staged runtime organizations",
                "integrity checks and semantic invariants",
                "literal protection and bounded native flow",
                "resource isolation and DM-only service policy",
            ],
            "retain_but_do_not_expand_without_new_evidence": [
                "identifier styles",
                "affine opcode/operand/register encodings",
                "record permutation and bootstrap shape variants",
                "rolling/Fletcher integrity formula variants",
                "decoy handlers",
            ],
            "explicit_only": ["packed bytecode"],
        },
    }
    material = json.dumps(result, sort_keys=True).encode()
    result["audit_sha256"] = hashlib.sha256(material).hexdigest()
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit Lurith protection value per unit of complexity.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = run_complexity_audit(args.root.resolve())
    payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
