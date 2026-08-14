# Lurith architecture (public version 4.2.3)

## Pipeline

```text
source
  → parser readiness + CST parse
  → input syntax/resource validation
  → watermark normalization
  → VM-family directive + strict macro expansion
  → candidate scoring/selection
  → CST-to-IR lowering
  → IR schema/control-flow/stack validation
  → polymorphic bytecode encoding
  → encoded bytecode validation
  → runtime emission
  → native opaque/state wrappers
  → native-flow reparse
  → local renaming
  → literal VM + integer masking
  → minification/emission
  → final syntax/resource validation
```

## Module boundaries

| Module | Responsibility |
|---|---|
| `syntax.py` | Offline baked grammar loading, readiness checks, CST parsing |
| `macros.py` | Strict Luraph-style subset and source VM-family directive expansion |
| `vm_family.py` | Named dispatcher/packing/integrity/execution organizations, including staged ALU mode |
| `candidate_analysis.py` | Protection-value/runtime-overhead scoring |
| `function_vm.py` | Compatibility facade and orchestration |
| `vm_lowering.py` | Supported CST constructs to label-based IR |
| `ir.py` | IR data model and assembly |
| `vm_schema.py` | Instruction names, operand counts, and stack effects |
| `vm_validate.py` | IR and encoded-bytecode correctness checks |
| `vm_optimize.py` | Safe IR superinstruction fusion |
| `vm_packing.py` | Varint program packing and round-trip validation |
| `vm_profile.py` | Per-output polymorphism configuration |
| `vm_integrity.py` | Program integrity material/checksums |
| `vm_runtime.py` | Shared inline/staged runtime emission and one-time protected numeric reconstruction |
| `vm_types.py` | Shared compiler/program result types |
| `native_flow.py` | Conservative non-VM opaque/state transforms |
| `scope.py` | Scope-aware source-local renaming |
| `vm.py` | Literal VM programs |
| `pipeline.py` | Ordered independently inspectable pass plan |
| `limits.py` | Source/token/depth/literal/generated-output ceilings |
| `isolation.py` | Killable per-job child process |

## Failure policy

- Missing/corrupted parser binaries block startup or the job.
- Invalid Lua and Luau block obfuscation.
- Forced VM functions fail with exact ranges and suggestions.
- Automatic candidates that cannot be proven safe remain native.
- IR or encoded-bytecode validation failure blocks emission.
- Native-flow output is reparsed before later passes.
- Final output is parsed again before delivery.

## Testing gates

- Unit and construct-matrix tests
- Real PUC Lua 5.1 differential tests
- Official Luau CLI differential tests
- Seeded grammar-style fuzzing
- Profile-diversity matrices
- Parser bake/offline/corruption tests
- Fly.io configuration, persistent-volume, and process-isolation checks
- Runtime/size/memory profiling
- Macro/family compatibility matrices
- Adversarial tamper classification and detector attribution
- Structural recovery and canonical-normalization scoring
