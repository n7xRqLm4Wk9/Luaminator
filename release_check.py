from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from benchmarks.release_report import render_release_markdown
from release_gate import evaluate_release

ROOT = Path(__file__).resolve().parent
DEFAULT_DIR = ROOT / "benchmarks" / "releases" / "4.2.3"


def _run(command: list[str], *, env: dict[str, str], log: Path) -> str:
    completed = subprocess.run(
        command,
        cwd=ROOT,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    log.write_text(completed.stdout, encoding="utf-8")
    if completed.returncode != 0:
        raise RuntimeError(f"command failed ({completed.returncode}): {' '.join(command)}; see {log}")
    return completed.stdout


def _count(pattern: str, text: str, label: str) -> int:
    match = re.search(pattern, text)
    if match is None:
        raise RuntimeError(f"unable to parse {label} check count")
    return int(match.group(1))


def main() -> int:
    parser = argparse.ArgumentParser(description="Run every Lurith 4.2.3 release gate and write evidence.")
    parser.add_argument("--lua51", type=Path, required=True)
    parser.add_argument("--luau", type=Path, required=True)
    parser.add_argument("--grammar-dir", type=Path, default=ROOT / ".tree-sitter")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_DIR)
    parser.add_argument("--force", action="store_true")
    parser.add_argument(
        "--resume", action="store_true", help="Reuse completed benchmark JSON files in an existing directory"
    )
    args = parser.parse_args()
    output = args.output_dir.resolve()
    if output.exists():
        if args.force:
            shutil.rmtree(output)
        elif not args.resume:
            parser.error(f"output directory exists: {output}; use --force or --resume")
    output.mkdir(parents=True, exist_ok=True)
    logs = output / "logs"
    logs.mkdir(exist_ok=True)
    env = dict(os.environ)
    env["LURITH_TS_GRAMMAR_DIR"] = str(args.grammar_dir.resolve())
    runtime_bin = str(args.lua51.resolve().parent)
    env["PATH"] = runtime_bin + os.pathsep + env.get("PATH", "")
    python = sys.executable
    lua51 = str(args.lua51.resolve())
    luau = str(args.luau.resolve())

    commands = (
        (
            "benchmark",
            [
                python,
                "benchmark_suite.py",
                "--lua51",
                lua51,
                "--luau",
                luau,
                "--lua51-label",
                "PUC Lua 5.1.5",
                "--luau-label",
                "Luau 0.733",
                "--transform-iterations",
                "3",
                "--runtime-iterations",
                "5",
                "--warmups",
                "1",
                "--output",
                str(output / "benchmark.json"),
                "--summary",
                str(output / "benchmark.md"),
            ],
        ),
        (
            "tamper",
            [
                python,
                "tamper_benchmark.py",
                "--candidate",
                "--lua51",
                lua51,
                "--luau",
                luau,
                "--output",
                str(output / "tamper.json"),
                "--summary",
                str(output / "tamper.md"),
            ],
        ),
        (
            "structure",
            [
                python,
                "structural_benchmark.py",
                "--lua51",
                lua51,
                "--luau",
                luau,
                "--runtime-iterations",
                "3",
                "--output",
                str(output / "structure.json"),
                "--summary",
                str(output / "structure.md"),
            ],
        ),
        (
            "constants",
            [
                python,
                "constant_benchmark.py",
                "--candidate",
                "--lua51",
                lua51,
                "--luau",
                luau,
                "--output",
                str(output / "constants.json"),
                "--summary",
                str(output / "constants.md"),
            ],
        ),
        (
            "packing",
            [
                python,
                "packing_benchmark.py",
                "--lua51",
                lua51,
                "--luau",
                luau,
                "--iterations",
                "10",
                "--output",
                str(output / "packing.json"),
                "--summary",
                str(output / "packing.md"),
            ],
        ),
        (
            "metamorphic",
            [
                python,
                "metamorphic_benchmark.py",
                "--lua51",
                lua51,
                "--luau",
                luau,
                "--output",
                str(output / "metamorphic.json"),
                "--summary",
                str(output / "metamorphic.md"),
            ],
        ),
        (
            "audit",
            [
                python,
                "audit_benchmark.py",
                "--output",
                str(output / "audit.json"),
                "--summary",
                str(output / "audit.md"),
            ],
        ),
        (
            "complexity",
            [
                python,
                "complexity_report.py",
                "--output",
                str(output / "complexity.json"),
                "--summary",
                str(output / "complexity.md"),
            ],
        ),
    )
    for name, command in commands:
        if args.resume and (output / f"{name}.json").exists():
            print(f"Reusing completed {name} evidence...")
            continue
        print(f"Running {name} evidence...")
        _run(command, env=env, log=logs / f"{name}.log")

    print("Running unit tests...")
    unit_env = dict(env)
    unit_env["LURITH_RELEASE_CHECK_RUNNING"] = "1"
    unit = _run(
        [python, "-m", "unittest", "discover", "-s", "tests", "-v"],
        env=unit_env,
        log=logs / "unit.log",
    )
    print("Running deterministic differential checks...")
    differential = _run(
        [python, "differential.py", "--lua51", lua51, "--luau", luau],
        env=env,
        log=logs / "differential.log",
    )
    print("Running seeded grammar differential checks...")
    fuzz = _run(
        [
            python,
            "fuzz_differential.py",
            "--lua51",
            lua51,
            "--luau",
            luau,
            "--cases",
            "100",
            "--seed",
            "1337",
            "--configs",
            "high,very-high",
        ],
        env=env,
        log=logs / "fuzz.log",
    )
    print("Running Ruff and compilation checks...")
    _run([python, "-m", "ruff", "check", "."], env=env, log=logs / "ruff.log")
    _run(
        [
            python,
            "-m",
            "compileall",
            "-q",
            "lurith",
            "benchmarks",
            "scripts",
            "tests",
            "benchmark_suite.py",
            "tamper_benchmark.py",
            "structural_benchmark.py",
            "staged_benchmark.py",
            "constant_benchmark.py",
            "packing_benchmark.py",
            "metamorphic_benchmark.py",
            "audit_benchmark.py",
            "complexity_report.py",
            "release_check.py",
            "release_gate.py",
        ],
        env=env,
        log=logs / "compile.log",
    )
    metamorphic = json.loads((output / "metamorphic.json").read_text(encoding="utf-8"))
    test_results = {
        "unit": {"passed": True, "checks": _count(r"Ran (\d+) tests", unit, "unit")},
        "differential": {
            "passed": True,
            "checks": _count(r"passed: (\d+)/(?:\d+)", differential, "differential"),
        },
        "fuzz": {"passed": True, "checks": _count(r"passed: (\d+)/(?:\d+)", fuzz, "fuzz")},
        "metamorphic": {"passed": metamorphic["summary"]["failed"] == 0, "checks": metamorphic["summary"]["checks"]},
        "ruff": {"passed": True},
        "compile": {"passed": True},
    }
    (output / "tests.json").write_text(
        json.dumps(test_results, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    result = evaluate_release(ROOT, output)
    report_payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
    report_path = output / "report.json"
    report_path.write_text(report_payload, encoding="utf-8")
    (output / "report.md").write_text(render_release_markdown(result), encoding="utf-8")
    if result["status"] == "pass" and output == DEFAULT_DIR.resolve():
        print("Validating the completed release report...")
        _run(
            [python, "-m", "unittest", "tests.test_release_gate", "-v"],
            env=env,
            log=logs / "release-gate.log",
        )
    checksums = []
    for path in sorted(output.glob("*.json")):
        checksums.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}")
    (output / "SHA256SUMS").write_text("\n".join(checksums) + "\n", encoding="utf-8")
    print(f"Release status: {result['status']} ({result['passed_gates']} passed, {result['failed_gates']} failed)")
    print(f"Report: {report_path}")
    return 0 if result["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
