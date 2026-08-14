# Benchmarks

Lurith keeps the 4.2.2 baseline under `benchmarks/baselines/4.2.2/` and the final 4.2.3 release evidence under `benchmarks/releases/4.2.3/`.

These are engineering tools, not runtime dependencies.

## Main benchmark

Measures correctness, Lua/Luau compatibility, transform success, output size, startup, sustained execution, sampled RSS, audit findings, and a small tamper smoke check.

```bash
python benchmark_suite.py \
  --lua51 /path/to/lua-5.1.5 \
  --luau /path/to/luau-0.733 \
  --compare benchmarks/baselines/4.2.2/benchmark.json
```

Raw timing samples and every case/config/dialect cell are retained. Missing runtimes stay unavailable; they are never counted as passes.

## Tamper benchmark

```bash
python tamper_benchmark.py \
  --candidate \
  --lua51 /path/to/lua-5.1.5 \
  --luau /path/to/luau-0.733 \
  --compare benchmarks/baselines/4.2.2/tamper.json
```

Outcomes are kept separate:

```text
accepted unchanged
correctly detected/rejected
wrong result
crash
unrelated failure
```

A crash is never counted as detection.

## Structural benchmark

```bash
python structural_benchmark.py \
  --lua51 /path/to/lua-5.1.5 \
  --luau /path/to/luau-0.733
```

`structural_analyzer.py` reports dispatcher/bootstrap shape, record fields, constants, code words, opcode meanings, instruction boundaries, basic blocks, edges, function boundaries, and canonical fingerprints.

## Focused benchmarks

```bash
python staged_benchmark.py --lua51 /path/to/lua-5.1.5 --luau /path/to/luau-0.733
python constant_benchmark.py --lua51 /path/to/lua-5.1.5 --luau /path/to/luau-0.733
python packing_benchmark.py --lua51 /path/to/lua-5.1.5 --luau /path/to/luau-0.733
python metamorphic_benchmark.py --lua51 /path/to/lua-5.1.5 --luau /path/to/luau-0.733
python audit_benchmark.py
python complexity_report.py
```

## Release check

```bash
python release_check.py \
  --lua51 /path/to/lua-5.1.5 \
  --luau /path/to/luau-0.733 \
  --force
```

The release check regenerates all evidence, runs unit/differential/fuzz/metamorphic checks, then applies explicit per-metric thresholds. It does not use an aggregate obfuscation score.

## Stored files

```text
benchmarks/baselines/4.2.2/
  benchmark.json
  tamper.json
  structure.json
  constants.json
  packing.json
  audit.json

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

## Interpretation

- Runtime/memory comparisons require identical runtime binary hashes.
- Very short startup measurements use an absolute noise floor.
- Static recovery does not imply original names or source text were reconstructed.
- Missing plaintext tokens do not imply cryptographic secrecy.
- Client-shipped code and decoders remain inspectable.
