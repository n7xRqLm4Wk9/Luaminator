# Release checks

Lurith 4.2.3 passed 29 explicit checks against the frozen 4.2.2 baseline.

```bash
python release_check.py \
  --lua51 /path/to/lua-5.1.5 \
  --luau /path/to/luau-0.733 \
  --force
```

## Required results

| Area | Threshold | 4.2.3 |
|---|---:|---:|
| Correctness | 160/160, no regression | 160/160 |
| Lua/Luau compatibility | all cells | 160/160 |
| Maximum per-cell size increase | ≤15% | -0.01% (slightly smaller) |
| Sustained output increase | ≤10% | -0.01% (slightly smaller) |
| Sustained runtime increase | ≤20% | 9.27% |
| Sampled RSS increase | ≤15% | 1.75% |
| Startup | ≤25% or ≤1 ms absolute | pass |
| Tamper detection | ≥4.2.2 | 73.2% → 73.2% |
| Benign false positives | 0 | 0 |
| Used-opcode recovery | ≤4.2.2 | 91.3% → 91.3% matrix mean |
| All-handler recovery | ≤4.2.2 | 65.5% → 55.5% matrix mean |
| Canonical high/very-high organizations | ≥2 | 2 |
| Final fixed constants | ≤10% and ≤baseline | 0% |
| Packed cache | 1 used / 0 unused | pass |
| Metamorphic checks | ≥750, all pass | 750/750 |
| Stable runtime fingerprints | 0 | 0 |
| Unused fields/duplicates/layout tests | none | none |
| Unit tests | ≥190 | 202 |
| Deterministic differential | ≥55 | 55 |
| Seeded grammar checks | ≥400 | 400 |

No combined obfuscation score is used. Each check records its baseline, candidate value, delta, threshold, subsystem, and evidence file.

## Stored release evidence

```text
benchmarks/releases/4.2.3/
  benchmark.json
  tamper.json
  structure.json
  constants.json
  packing.json
  metamorphic.json
  audit.json
  complexity.json
  tests.json
  report.json
  report.md
  SHA256SUMS
```

The startup rule includes a 1 ms absolute floor because process-launch medians near 2 ms produce misleading percentages from sub-millisecond scheduler noise.
