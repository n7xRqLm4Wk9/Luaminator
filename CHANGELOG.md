# Changelog

## 4.2.3

### Rebrand and packaging

- Renamed the product, Python package, environment variables, watermark, output suffix, deployment resources, and public documentation from Luaminator to **Lurith**.
- Changed generated Discord and CLI artifacts to `<stem>.lurith.txt`.
- Added the exact `Lurith 4.2.3` watermark while still replacing legacy Luaminator watermarks during re-obfuscation.
- Kept legacy `@luaminator-*` source controls as input-only compatibility aliases; new documentation and examples use `@lurith-*`.
- Removed superseded release-note files, duplicate release evidence, stale archives, and temporary review/build artifacts.
- Packaged the release as a single `Lurith-4.2.3` folder with no ZIP inside it.

### Discord UX

- Reworked `.help` into a concise quick-start panel showing the user's current protection and VM-family settings.
- Added readable aliases: `.obfuscate`, `.config`, `.vm`, `.health`, and `.commands`.
- Made uptime and successful-job summaries easier to scan.
- Invalid or incomplete `.obf` requests no longer consume the persistent cooldown; valid jobs remain limited to exactly one every 10 seconds.
- Simplified completion messages while retaining job ID, SHA-256 prefix, size, VM, transform, and integrity details.

### Validation

- Rebased release checks on the immutable 4.2.2 evidence and promoted version 4.2.3 only after the complete correctness, differential, fuzz, metamorphic, lint, compilation, and release-gate checks passed.

## 4.2.2

### Maintenance fixes

- Fixed VM result-list materialization so calls, table list fields, assignments, returns, and trailing varargs preserve every value, including middle and `nil` values; added explicit four-value and two-value runtime regressions.
- Kept the existing conservative rejection for a multi-return call used as the only argument to another call.
- Prevented the native control-flow pass from applying overlapping replacements to a callback call and statements inside its callback, which could emit malformed `end)` / `end` sequences.
- Replaced Render deployment files with an always-on, single-Machine Fly.io configuration backed by a persistent volume and health checks.
- Hardened container startup by dropping root privileges after volume preparation and made JSON state replacement durable, private, and crash-safe.
- Fixed clean `release_check.py --force` runs so report-dependent tests wait for the newly generated candidate report instead of failing because the prior report was intentionally removed.

### Correctness and compatibility

- Added a fixed Lua 5.1/Luau benchmark corpus with machine-readable results and per-case reporting.
- Added 750 metamorphic checks across 15 config/VM-family combinations.
- Kept unsupported closures, recursion, result-list expansion, indexed assignments, and coroutine yielding conservative instead of approximating semantics.
- Baked and hash-checked Lua/Luau parsers remain blocking requirements.

### VM and integrity

- Added explicit handle presence, VM entry-state, parameter-frame, and constant-load stack checks.
- Added the staged fetch/execute runtime with a grouped ALU.
- Added `auto`, `classic`, `balanced`, `packed`, and `staged` VM families.
- Reduced measured semantic opcode recovery for staged output while preserving the same IR and bytecode semantics.
- Protected finite VM numeric constants through the existing literal decoder and one-time reconstruction.
- Made packed bytecode explicit-only after measuring worse default size/startup tradeoffs.
- Kept lazy packed decoding at exactly one decode on first use and zero when unused.

### Source controls

- Added a strict compatibility subset for `LPH_JIT`, `LPH_JIT_MAX`, `LPH_NO_VIRTUALIZE`, `LPH_OBFUSCATED`, and `LPH_LINE`.
- Added source, CLI, and Discord VM-family configuration.
- Added persistent `.vmcfg` settings and owner `.setuservm` control.
- Unsupported `LPH*` macros fail clearly instead of pretending to provide encryption, JIT, crash, stack-allocation, or no-upvalue guarantees.

### Auditing and maintenance

- Expanded output auditing with token similarity, identifier overlap/entropy, runtime fingerprints, structural recovery, and canonical instruction fingerprints.
- Added deterministic adversarial tamper classification where crashes never count as detection.
- Consolidated atomic persistence, CST traversal, and parameter extraction helpers.
- Removed tests tied only to private file/module layout.
- Removed packing from auto/staged profiles and froze evidence-poor cosmetic profile expansion.

### Release validation

- Passed 29/29 release gates against the immutable 4.2.1 baseline.
- Passed 198 unit tests, 55 deterministic differential checks, 400 seeded grammar checks, and 750 metamorphic checks.
- Promoted the public version and watermark to 4.2.2 only after all release checks passed.

## 4.2.1

- Added polymorphic bootstrap initializers with encoded signed handles, canaries, and dispatcher/profile manifests.
- Added high-tier sampled full-verification schedules without using global randomness.
- Added independent constant-pool canaries and per-call decoded-cache checks.
- Added randomized bounded decoy opcodes and opaque trap handlers.
- Added safe mixed decimal/hex metadata emission.
- Added optional Roblox capability assertions without debug-library or proxy heuristics.
- Changed Discord and CLI artifacts to `*.luaminated.txt`.
- Enforced DM-only command execution before cooldown/download/obfuscation work.
- Added persistent owner-managed blacklist controls with owner ID `1271121429295005776` as the default.
- Added owner user lookup, config override, cooldown reset, aggregate usage stats, and stats reset commands.
- Added persistent blacklist and usage-stat paths to Render Blueprints.

## 4.2.0

- Baked Lua and Luau tree-sitter grammar binaries into Docker images during build.
- Replaced runtime `tree_sitter_language_pack.get_language()` calls with direct loading of verified local `.so` files.
- Added a hash-checked grammar manifest and startup readiness fixtures for both Lua and Luau.
- Removed silent Luau parser fallback: missing grammars and syntax errors now block the job/deployment loudly.
- Pinned tree-sitter package versions to keep the baked grammar ABI reproducible.
- Added an explicit ordered pass plan from parsing through output validation.
- Added per-pass options and active-pipeline reporting.
- Added an instruction schema shared by lowering and validation.
- Added IR operand, index, label, control-flow, stack-underflow, and stack-join validation.
- Added encoded bytecode decoding checks for opcode collisions, truncation, and invalid jump boundaries.
- Added IR instruction and encoded bytecode word metrics to CLI and Discord results.
- Added a deterministic construct matrix covering expressions, control flow, loops, tables, calls, closures, upvalues, returns, and varargs.
- Expanded the real-runtime differential harness to 55 checks.
- Added grammar-style seeded differential fuzzing.
- Added compilation, output-size, runtime-overhead, memory, IR, and bytecode profiling.
- Added a conservative protection-value/runtime-overhead cost model for automatic selection.
- Added `--@luaminator-hot` to exclude known high-frequency functions from automatic virtualization.
- Added exact source ranges, excerpts, construct-specific suggestions, and fallback advice to forced-mode errors.
- Unsupported automatic candidates continue to skip cleanly; forced candidates report validation failures before emission.
- Added parser-backed native opaque predicates and bounded single-statement state wrappers.
- Added generated-runtime prefix exclusion and mandatory native-flow output reparsing.
- Added config-scaled native-flow metrics to CLI and Discord DM results.
- Split VM types, shared helpers, CST lowering, integrity calculation, and runtime emission into focused modules.
- Reduced `function_vm.py` to a compatibility/orchestration facade.
- Raised attachment, raw-URL, and engine source limits from 512 KiB/2 MiB to a consistent 5 MiB.
- Expanded token, literal, and generated-output safeguards for larger inputs and raised isolated-job timeout to 60 seconds.
- Added module-boundary, native-flow, and five-MiB limit regression tests.
- Added optional base-128 varint packing for high/very-high statement-VM programs with round-trip validation and lazy decode caching.
- Added three non-1:1 superinstructions for common local-add/store and compare/jump sequences.
- Added packed-byte and fused-instruction metrics to CLI and Discord results.
- Added `audit_output.py` to flag known stable recovery anchors in generated files.
- Added wrapper-to-program guard binding and per-call decoded-cache sentinel checks.
- Added canonical numeric-constant integrity material across decimal, hexadecimal, and binary literals.
- Extended program-record permutation and integrity coverage to guard/sentinel metadata.

## 4.1.0

- Added the requested versioned Luaminator watermark with directive/shebang preservation and de-duplication.
- Added per-output VM profile generation across dispatcher, loop, prelude, naming, stack, encoding, record, handle, and integrity dimensions.
- Added linear, balanced binary-tree, and bucketed two-stage dispatchers.
- Added upward and downward stack conventions with randomized stack origins.
- Added raw and affine-mapped local-register file conventions.
- Added affine opcode encoding and optional affine operand/jump-target encoding.
- Added randomized program-record layouts and three handle-range families.
- Added rolling and two-lane Fletcher-style integrity families with randomized parameters.
- Replaced stable VM runtime errors with randomized opaque tokens.
- Added three generated identifier styles across source renaming and generated runtimes.
- Removed force-virtualization annotation comments from generated output.
- Added conservative automatic VM candidate selection for medium/high/very-high configs.
- Added `--@luaminator-no-vm` as an explicit automatic-selection override.
- Automatic candidates are fully lowered before selection and are skipped on any unsupported construct.
- Added table constructors with list, named, and computed fields.
- Added safe single-target bracket and dot table assignments.
- Added safe generic iterator triples and up to four loop variables.
- Added non-capturing, non-recursive nested function support.
- Added up to four fixed returns and native tail-return propagation.
- Added common vararg reads, returns, `select`, and tail forwarding.
- Added single upvalue/global writes and compound writes through generated setter frames.
- Added profile diversity, affine round-trip, watermark, fingerprint-removal, and 120-case runtime matrix tests.

## 4.0.5

- Changed guild command delivery so obfuscated files are sent only through the requesting user's DMs.
- Added a safe failure response when a user blocks DMs; protected output is never posted publicly as fallback.
- Added randomized VM program integrity checks over bytecode, frame metadata, and runtime string constants.
- Added `off`, `once`, and `always` integrity modes across protection configs.
- Added cached one-time verification for medium/high and per-call verification for very-high.
- Added integrity-mode reporting to Discord results and tamper-trip runtime tests.
- Adopted five-step patch releases (`4.0.0`, `4.0.5`, `4.1.0`, ...).

## 4.0.0

- Added a real label-based intermediate representation with deterministic assembly.
- Replaced per-function expression interpreters with one shared randomized statement VM.
- Added VM local slots, parameters, lexical scopes, and local shadowing.
- Added local declarations, simultaneous scalar assignments, and Luau compound assignments.
- Added `if`/`elseif`/`else`, `while`, `repeat`, numeric `for`, `break`, and Luau `continue` lowering.
- Added global/upvalue read frames, table reads, direct calls, and method calls.
- Added strict rejection of unsupported multi-return, table-write, closure, generic-loop, and vararg semantics.
- Added shared program records, randomized handles, constants, externals, and one runtime dispatcher.

## 3.1.0

- Added free Web Service and paid Background Worker Blueprints for Render.
- Added Render-compatible liveness and readiness endpoints.
- Added `.status`, version, uptime, gateway latency, and active-worker reporting.
- Added non-sensitive job IDs and structured lifecycle logging without source contents or credentials.
- Added true short-circuit `and`/`or` instructions to the annotated function VM.
- Tuned isolated-worker limits for 512 MB Render instances.

## 3.0.0

- Rebranded the project and output files to Luaminator.
- Added the `--@luaminator-vm` marker while retaining the legacy marker.
- Added killable child-process isolation with wall-clock and Linux memory/CPU limits.
- Added engine limits for source size, tokens, syntax depth, literals, VM instructions, and generated output.
- Added persistent 10-second cooldowns that survive restarts.
- Added immediate overload rejection instead of allowing an unbounded worker queue.
- Added Koyeb settings for cooldown persistence and isolated-job limits.

## 2.0.0

- Added Tree-sitter Lua/Luau concrete syntax analysis.
- Added strict Lua input validation and generated-output validation.
- Added conservative Luau fallback for grammar-version mismatches.
- Added scope-aware renaming for local variables, parameters, loop bindings, local functions, and upvalue references.
- Preserved globals, method/property names, table field names, labels, and type identifiers.
- Added randomized non-sequential literal handles and shuffled constant-pool layout.
- Added randomized decoder handler order and config-dependent string fragmentation.
- Added opt-in `--@luaminator-vm` function-expression stack VM with randomized instructions.
- Added detailed result statistics for renamed locals and VM-compiled functions.
- Added a benchmark utility and expanded syntax, scope, UTF-8, VM, and corpus tests.

## 1.2.0

- Added Koyeb Worker/Web Service compatibility and health endpoints.
- Added a 10-second per-user cooldown, bounded workers, persistent configs, integer masking, and output fingerprints.
