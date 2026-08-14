# Testing and benchmarks

Bake the pinned parsers first:

```bash
python scripts/bake_tree_sitter.py --cache-dir .tree-sitter
export LURITH_TS_GRAMMAR_DIR=.tree-sitter
```

## Unit tests

```bash
python -m unittest discover -s tests -v
```

## Runtime differential checks

```bash
python differential.py --lua51 /path/to/lua-5.1.5 --luau /path/to/luau-0.733
python fuzz_differential.py \
  --lua51 /path/to/lua-5.1.5 \
  --luau /path/to/luau-0.733 \
  --cases 100 \
  --seed 1337 \
  --configs high,very-high
```

## Metamorphic matrix

```bash
python metamorphic_benchmark.py \
  --lua51 /path/to/lua-5.1.5 \
  --luau /path/to/luau-0.733
```

The fixed matrix covers 13 semantic families, 25 Lua/Luau equivalence groups, 15 config/VM-family combinations, and 750 generated runtime checks.

## Benchmark tools

```bash
python benchmark_suite.py --lua51 /path/to/lua-5.1.5 --luau /path/to/luau-0.733
python tamper_benchmark.py --candidate --lua51 /path/to/lua-5.1.5 --luau /path/to/luau-0.733
python structural_benchmark.py --lua51 /path/to/lua-5.1.5 --luau /path/to/luau-0.733
python staged_benchmark.py --lua51 /path/to/lua-5.1.5 --luau /path/to/luau-0.733
python constant_benchmark.py --lua51 /path/to/lua-5.1.5 --luau /path/to/luau-0.733
python packing_benchmark.py --lua51 /path/to/lua-5.1.5 --luau /path/to/luau-0.733
python audit_benchmark.py
python complexity_report.py
```

See `benchmarks/README.md` for stored baseline/release file names and metric interpretation.

## Release check

```bash
python release_check.py \
  --lua51 /path/to/lua-5.1.5 \
  --luau /path/to/luau-0.733 \
  --force
```

The release check regenerates all evidence, runs correctness suites, and evaluates explicit size, runtime, memory, tamper, structural, constant, packing, audit, and complexity gates.

## Regression policy

Every newly discovered semantic bug must be reduced to a fixed test or metamorphic corpus case before its fix is accepted. Unsupported semantics must fail clearly or stay native; tests must never approve silent approximation.
