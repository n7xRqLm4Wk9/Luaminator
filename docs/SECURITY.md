# Security model

Lurith raises the cost of straightforward static inspection and accidental/generated-data tampering. It does not make client-shipped code impossible to analyze.

## Protection layers

- Parser-backed local renaming and native statement transforms.
- Literal bytecode with caching and randomized layouts.
- Optional statement VM for supported named local functions.
- Inline and staged/grouped-ALU interpreter organizations.
- Randomized opcode, operand, register, stack, record, handle, bootstrap, and naming layouts.
- Program checksums, sentinels, constant canaries, guard binding, handle validation, entry-state checks, parameter-frame checks, and fixed stack-transition checks.
- Optional explicit packed representation with one-time lazy decoding.
- Process/resource isolation, safe URL fetching, DM-only delivery, cooldowns, and owner-managed access controls.

## Measured results

Against the frozen 4.2.2 benchmark:

- harmful tamper detection retained: 73.2% → 73.2%;
- benign tamper false positives: 0;
- fixed final string/finite-number token recovery retained: 0% → 0%;
- staged used-opcode semantic recovery remains 64.7% on matched samples;
- 750/750 metamorphic checks passed;
- 160/160 correctness/compatibility cells passed.

## Known limitations

- Runtime values can be observed in a controlled client.
- Shipped decoders, interpreters, and expected integrity data can be studied or patched.
- Instruction boundaries and control-flow edges remain recoverable in the fixed structural benchmark.
- Inline handler semantics are recognizable; staged handlers require more interprocedural work but are still analyzable.
- One-time and sampled integrity modes intentionally have wider post-verification windows than always mode.
- Unsupported capturing closures, recursive nested closures, unrestricted result-list shapes, mixed indexed assignments, and VM-boundary coroutine yielding remain native or are rejected.
- Packed code is a representation choice, not measured stronger protection.

Keep secrets, authorization, economic decisions, and privileged logic on a server.

## Tamper outcome rules

The tamper benchmark separates:

```text
accepted unchanged
correctly detected/rejected
wrong result
crash
unrelated failure
```

A generic crash is never counted as successful detection.

## Reporting

Do not send source code, bot tokens, credentials, or private URLs in bug reports. Include the public version, config/family, dialect, minimized non-sensitive reproduction, and relevant error message.
