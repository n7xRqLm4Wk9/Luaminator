# Performance baseline (public version 4.2.2)

Measured on 2026-08-13 with locally built PUC Lua 5.1.5. The benchmark invokes a VM-protected numeric function in a 20,000-iteration loop. Process startup is included, so results are directional rather than laboratory-grade.

## Three-run timing sample

| Config | Compile | Runtime | Runtime slowdown | Output bytes | Expansion |
|---|---:|---:|---:|---:|---:|
| low | 56.08 ms | 708.31 ms | 41.98× | 17,171 | 53.83× |
| normal | 94.86 ms | 457.45 ms | 27.11× | 16,017 | 50.21× |
| medium | 113.92 ms | 1,002.10 ms | 59.39× | 17,550 | 55.02× |
| high | 49.32 ms | 559.70 ms | 33.17× | 20,465 | 64.15× |
| very-high | 51.08 ms | 646.43 ms | 38.31× | 21,799 | 68.34× |

Baseline runtime was 16.87 ms. The protected function produced 47 IR instructions and 85 encoded words.

## Peak RSS sample

Linux `/proc/<pid>/status` sampling reported roughly 2.5–2.7 MiB peak RSS for the small standalone Lua process. This number is runtime- and host-specific.

## Follow-up sample with native-flow pass enabled

A later three-run sample on the same host produced a much faster 3.07 ms baseline, so process-startup noise inflated measured slowdown ratios to roughly 72×–208×. Output remained approximately 50×–68× larger and peak RSS remained around 2.5–2.7 MiB. This confirms the qualitative conclusion but also shows that short subprocess benchmarks are noisy; use longer Roblox-representative workloads before making optimization decisions.

## Packed-code and superinstruction follow-up

Packed programs decode lazily and cache the decoded table back into their program record. Cache instrumentation confirmed one decode across 41 calls and zero decodes when unused. A matched benchmark found packing increased final size by 7.12%, increased first-call time by 54.63% on Lua 5.1 and 26.22% on Luau, and did not reduce structural recovery. Packing is therefore explicit-only; auto and staged profiles use table code. The explicit decoder now captures `string.byte` once. Superinstructions reduced a representative function from 47 to 41 IR dispatch instructions and from 85 to 79 encoded words.

## Conclusions

- The statement VM is expensive and should not protect known hot functions by default.
- `--@lurith-no-vm` should be used for tight per-frame or high-frequency callbacks.
- Output expansion is currently dominated by the shared dispatcher and literal VM.
- Integrity mode and dispatcher profile affect runtime enough that config ordering is not strictly monotonic.

## Optimization priorities

1. Add hot-function hints to candidate analysis.
2. Fuse common instruction sequences.
3. Avoid rebuilding setter and vararg frames when not required.
4. Separate lightweight and heavy dispatcher profile pools.
5. Pack program words instead of emitting large Lua numeric tables.
6. Benchmark Roblox-representative workloads rather than optimizing only synthetic loops.
