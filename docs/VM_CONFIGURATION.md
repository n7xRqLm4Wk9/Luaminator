# Luraph-style macro subset and VM profile families

Lurith provides a deliberately small compatibility subset for common Luraph-style source patterns. This is not Luraph, does not use Luraph code, and does not claim full macro compatibility.

## Supported callable macros

| Macro | Lurith behavior |
|---|---|
| `LPH_JIT(function ... end)` | Removes the identity wrapper and keeps the anonymous function native. It does **not** provide native machine-code JIT compilation. |
| `LPH_JIT_MAX(function ... end)` | Same safe native-function policy as `LPH_JIT`; no fake “maximum JIT” claim. |
| `LPH_NO_VIRTUALIZE(function ... end)` | Removes the identity wrapper; the anonymous function remains outside Lurith's named-function statement VM. |

Each requires exactly one anonymous function expression. Passing an existing variable, extra arguments, or no argument is rejected with a source-located error.

## Supported value macros

| Macro | Lurith behavior |
|---|---|
| `LPH_OBFUSCATED` | Compile-time `true`. Exact `if LPH_OBFUSCATED` and `if not LPH_OBFUSCATED` branches are folded while preserving branch scope. |
| `LPH_LINE` | Replaced with its original one-based source line before other macro folding changes line positions. |

Supported names are removed from generated output. Names inside comments and strings are ignored.

## Passthrough shims

For running source before obfuscation, copy or load:

```text
examples/luraph_macro_shims.lua
```

The standard shape is supported:

```lua
if not LPH_OBFUSCATED then
    LPH_JIT = function(value) return value end
    LPH_JIT_MAX = function(value) return value end
    LPH_NO_VIRTUALIZE = function(value) return value end
    LPH_LINE = 0
end
```

Lurith folds this guarded branch away. `LPH_LINE = 0` is only an unobfuscated fallback; the compiler supplies the real source line.

## Explicitly unsupported macros

Unsupported or misplaced identifiers beginning with `LPH` are rejected rather than silently passed through. In particular, Lurith does not pretend to implement:

- `LPH_ENCFUNC` / server-keyed function encryption;
- `LPH_ENCSTR`, `LPH_ENCNUM`, or v15 keyed encryption behavior;
- `LPH_CRASH` or context-corrupting crash traps;
- `LPH_STACKALLOC`, `LPH_PRECHECK`, or `LPH_REWRITE`;
- `LPH_NO_UPVALUES` proxy guarantees.

Those features have semantics or cryptographic claims that Lurith cannot honestly emulate with its current architecture.

## VM profile families

Families select documented interpreter structures. `classic`, `balanced`, and `packed` use the standard organizations; `staged` uses the measured fetch/execute and grouped-ALU organization.

| Family | Dispatcher | Code | Integrity formula | Requirement |
|---|---|---|---|---|
| `auto` | Config-selected random family | Config-selected | Config-selected | Any config |
| `classic` | Linear | Numeric table | Rolling | Any config |
| `balanced` | Binary tree | Numeric table | Fletcher | Normal or higher |
| `packed` | Bucketed | Packed varints | Fletcher | High or very-high |
| `staged` | Bucketed + two-state fetch/execute + grouped ALU | Numeric table | Fletcher | High or very-high |

The config still controls the verification schedule (`off`, `once`, `sampled`, `always`), automatic candidate thresholds, native flow, superinstructions, and other protection behavior.

Invalid combinations fail clearly. For example, `packed` with `medium` is rejected instead of silently downgrading.

### Source directive

Place one directive before source code, after any shebang/Luau mode directive:

```lua
--@lurith-vm-family packed
```

Alias:

```lua
--@lurith-vm-profile packed
```

If an external caller also selects a non-auto family and it conflicts with the source directive, obfuscation fails instead of applying hidden precedence.

### CLI

```bash
python cli.py script.lua --config high --vm-family packed
```

### Discord DM bot

```text
.vmcfg
.vmcfg packed
.vmcfg reset
.obf high packed
.obf high packed https://example.com/script.lua
```

Selections persist in `data/user_vm_families.json` by default. Owner override:

```text
.setuservm <user-id-or-mention> <family>
```

Guild use remains blocked before configuration, cooldown, download, or obfuscation work.

## Metrics

`ObfuscationResult` now reports:

- `vm_family`;
- `expanded_macros`;
- `macro_names`.

CLI and Discord responses include the effective family and expansion count.

## Measured structural limitation

The structural benchmark normalized `classic`, `balanced`, and `packed` cheaply. The `staged` family changes execution organization and lowers direct semantic handler recovery, but it remains analyzable; see `docs/SECURITY.md`.
