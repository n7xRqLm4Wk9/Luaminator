# Lurith 4.2.3 release gate report

**Status:** `pass`  
**Baseline:** `4.2.2`  
**Passed gates:** `29`  
**Failed gates:** `0`  
**Candidate engine:** `136152a9de54f7441a2f52636645108b58417df937445674d21b1d0051d67dba`

No gate uses a combined obfuscation score. Each threshold, baseline, candidate value, delta, subsystem, and evidence file is reported separately.

| Gate | Subsystem | Metric | Threshold | Baseline | Candidate | Delta | Pass | Evidence |
|---|---|---|---|---:|---:|---:|---:|---|
| `version.release` | release identity | candidate public version | exactly 4.2.3 | 4.2.2 | 4.2.3 | n/a | yes | `benchmark.json` |
| `version.evidence` | release identity | all candidate evidence versions | all exactly 4.2.3 | n/a | {"audit": "4.2.3", "benchmark": "4.2.3", "complexity": "4.2.3", "constants": "4.2.3", "metamorphi... | n/a | yes | `benchmark.json..complexity.json` |
| `correctness.benchmark` | correctness/compatibility | Benchmark suite exact observable correctness | 160/160 and zero status regressions | 160 | 160 | 0 | yes | `benchmark.json` |
| `compatibility.runtimes` | correctness/compatibility | Lua 5.1 + Luau compatibility | all available cells pass | 160 | 160 | 0 | yes | `benchmark.json` |
| `size.max-cell` | output size | maximum per-cell output increase | <= 15% | 0.0000 | -0.0108 | -0.0108 | yes | `benchmark.json` |
| `performance.runtime` | execution performance | maximum sustained workload runtime increase | <= 20% | 0.0000 | 9.2664 | 9.2664 | yes | `benchmark.json` |
| `performance.memory` | memory | maximum sampled sustained-workload RSS increase | <= 15% where measurable | 0.0000 | 1.7470 | 1.7470 | yes | `benchmark.json` |
| `size.workload` | output size | maximum sustained-workload output increase | <= 10% | 0.0000 | -0.0115 | -0.0115 | yes | `benchmark.json` |
| `performance.startup` | startup | no-op runtime startup delta | each runtime <= 25% or <= 1.0 ms absolute (process-noise floor) | 0.0000 | [{"absolute_ms": -0.738119, "dialect": "lua51", "percent": -30.80126289855749}, {"absolute_ms": -... | n/a | yes | `benchmark.json` |
| `tamper.detection` | tamper resistance | harmful explicit detection rate | >= 4.2.2 baseline | 0.7320 | 0.7320 | 0.0000 | yes | `tamper.json` |
| `tamper.false-positive` | tamper resistance | benign false positives | 0 | 0 | 0 | 0 | yes | `tamper.json` |
| `structural.used-opcodes` | structural recovery | used_opcode_meanings | candidate recovery <= 4.2.2 | 0.9128 | 0.9128 | 0.0000 | yes | `structure.json` |
| `structural.all-handlers` | structural recovery | all_handler_meanings | candidate recovery <= 4.2.2 | 0.6552 | 0.5553 | -9.9952 | yes | `structure.json` |
| `structural.instruction_boundaries_exact` | structural recovery | instruction_boundaries_exact | measurement remains complete (1.0) | 1.0000 | 1.0000 | 0.0000 | yes | `structure.json` |
| `structural.basic_blocks` | structural recovery | basic_blocks | measurement remains complete (1.0) | 1.0000 | 1.0000 | 0.0000 | yes | `structure.json` |
| `structural.control_flow_edges` | structural recovery | control_flow_edges | measurement remains complete (1.0) | 1.0000 | 1.0000 | 0.0000 | yes | `structure.json` |
| `structural.organizations` | VM diversification | canonical auto execution organizations | >= 2 for high and very-high | 1 | 2 | 1 | yes | `structure.json` |
| `constants.final` | constant recovery | final straightforward fixed-constant recovery | <= baseline and <= 10% | 0.0000 | 0.0000 | 0.0000 | yes | `constants.json` |
| `packing.cache` | packing/cache | lazy decode count | 1 when used, 0 when unused | {"lua51": {"called_41_times": 1, "never_called": 0}, "luau": {"called_41_times": 1, "never_called... | {"lua51": {"called_41_times": 1, "never_called": 0}, "luau": {"called_41_times": 1, "never_called... | n/a | yes | `packing.json` |
| `packing.explicit-cost` | packing/cache | explicit packed output premium | direct source <= baseline; final output <= baseline + 0.25 percentage points | {"direct": 6.075329420453213, "final": 4.7408089292906075} | {"direct": 6.075093283582089, "final": 4.869812153424036} | {"direct": -0.00023613687112344905, "final": 0.12900322413342824} | yes | `packing.json` |
| `metamorphic.matrix` | metamorphic correctness | all profile/variant runtime checks | all pass; >= 750 checks | n/a | 750/750 | n/a | yes | `metamorphic.json` |
| `audit.stable-fingerprints` | output audit | known stable runtime fingerprints | 0 | 0 | 0 | n/a | yes | `audit.json` |
| `audit.constants` | output audit | final straightforward constants | 0% | 0.0000 | 0.0000 | 0 | yes | `audit.json` |
| `complexity.audit` | complexity | unused fields/duplicates/layout tests | all empty | n/a | {"duplicates": 0, "layout_tests": 0, "unused_config": [], "unused_profile": []} | n/a | yes | `complexity.json` |
| `tests.unit` | test gates | unit checks | pass and >= 190 | n/a | {"checks": 202, "passed": true} | n/a | yes | `tests.json` |
| `tests.differential` | test gates | differential checks | pass and >= 55 | n/a | {"checks": 55, "passed": true} | n/a | yes | `tests.json` |
| `tests.fuzz` | test gates | fuzz checks | pass and >= 400 | n/a | {"checks": 400, "passed": true} | n/a | yes | `tests.json` |
| `tests.metamorphic` | test gates | metamorphic checks | pass and >= 750 | n/a | {"checks": 750, "passed": true} | n/a | yes | `tests.json` |
| `tests.lint-compile` | test gates | Ruff and Python compilation | both pass | n/a | {"compile": {"passed": true}, "ruff": {"passed": true}} | n/a | yes | `tests.json` |

## Failures

No release gate failed.

## Release policy

- Correctness and compatibility failures are blocking.
- A crash never counts as tamper detection.
- Short-case timing noise is not a release gate; the sustained workload is.
- Runtime and memory comparisons require identical runtime binary hashes.
- Structural and audit recovery are reported as individual features.
- The complexity audit freezes evidence-poor cosmetic expansion.
- Version 4.2.3 is published only when every gate passes after the version bump.
