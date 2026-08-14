# Lurith 4.2.3

Lurith 4.2.3 is a measured hardening release built against the immutable 4.2.2 baseline.

This release does not claim that client-shipped Lua is undeobfuscatable. Each retained protection has a defined purpose, measured effect, cost, regression evidence, and documented limitation.

## Highlights

### Lurith identity

- Product and package renamed to **Lurith**.
- Version, watermark, output suffix, module imports, environment variables, parser manifest, Docker/Fly resources, and documentation now use the new name.
- Output artifacts use `<stem>.lurith.txt`.
- New source controls use `@lurith-*`; legacy `@luaminator-*` controls remain accepted as input-only compatibility aliases.
- Discord help, settings discovery, error guidance, aliases, uptime, and completion summaries were streamlined.

### Maintenance update

- Dynamic VM result lists now preserve all middle and `nil` values in calls, table fields, assignments, returns, and vararg forwarding.
- Native control-flow replacements cannot overlap across callback boundaries, preventing malformed `end)` / `end` output.
- Fly.io is now the supported hosted deployment, with one always-on Machine and persistent `/data` volume.
- Container privilege dropping and durable private state writes strengthen hosted operation.

### Unified release evidence

- Fixed Lua/Luau corpus with per-cell JSON and Markdown reports.
- Immutable 4.2.2 correctness, performance, tamper, structural, constant, packing, and audit baselines.
- 29 explicit 4.2.3 release gates; all pass.
- No aggregate “obfuscation score.”

### Semantic integrity

Added focused checks for:

- wrapper handle/program identity;
- VM entry instruction state;
- NaN-safe parameter-frame consistency;
- fixed `CONST` stack transitions.

Integrity-enabled weak tamper cells fell from 26 to 6 in the fixed mutation matrix.

### Staged VM organization

High and very-high can use a staged fetch/execute interpreter with a grouped ALU.

- Frozen-analyzer used-opcode recovery: 94.1% inline → 64.7% staged.
- All-handler recovery: 68% inline → 42% staged.
- Matched measured cost: up to 12.23% runtime and 5.46% output.

The staged family is available through source, CLI, and Discord.

### VM families

```text
auto
classic
balanced
packed
staged
```

`packed` is explicit-only after the packing benchmark found unfavorable default tradeoffs. Auto and staged profiles use table code.

### Luraph-style compatibility subset

Supported:

```text
LPH_JIT
LPH_JIT_MAX
LPH_NO_VIRTUALIZE
LPH_OBFUSCATED
LPH_LINE
```

This is a strict compatibility subset. `LPH_JIT` does not claim machine-code JIT. Unsupported encryption, crash, stack-allocation, rewrite, precheck, and no-upvalue macros fail clearly rather than pretending to work.

### Constant recovery

Finite VM numeric constants at medium and above reuse protected literal strings and convert once during record creation.

- Fixed final straightforward constant recovery: 43.2% → 0%.
- Maximum main-benchmark output increase from this change: 4.80%.
- Sustained workload increase: 1.41%.

Runtime values remain observable in a controlled client; this raises straightforward extraction cost rather than providing cryptographic secrecy.

### Packing policy

Matched baseline evidence showed packed code was:

- 7.12% larger in final output;
- 54.63% slower on Lua 5.1 first use;
- 26.22% slower on Luau first use;
- equally recoverable structurally.

Packing is therefore explicit-only. Lazy decoding remains correct: one decode on first use and zero when unused.

### Metamorphic correctness

- 13 semantic families.
- 25 Lua/Luau equivalence groups.
- 15 config/family profiles.
- 750/750 generated runtime checks passed.

Coverage includes closures, upvalues, scopes, varargs, multiple returns, tail calls, recursion, coroutines, metamethods, tables, evaluation order, numeric/string edges, unusual control flow, macros, and typed Luau `continue`.

### Output leakage audit

Feature-level audit now reports:

- normalized token and profile fingerprints;
- identifier overlap/entropy;
- dispatcher/bootstrap/packing recovery;
- opcode, metadata, constants, instruction boundaries, blocks, and edges;
- bootstrap and instruction-pattern similarity.

Current direct-output recovery remains high for boundaries, edges, dispatcher, and record roles. These limitations are explicit.

### Complexity cleanup

- Consolidated four atomic JSON writers.
- Consolidated three CST walkers and two parameter extractors.
- Removed implementation-layout tests.
- No unused config/profile fields remain.
- No exact multi-statement production function duplicates remain.
- Cosmetic polymorphism expansion is frozen without new evidence.

## User controls

### CLI

```bash
python cli.py script.lua --config high --vm-family staged
```

### Source

```lua
--@lurith-vm-family staged
```

### Discord DMs

```text
.vmcfg
.vmcfg staged
.vmcfg reset
.obf high staged
```

VM-family selections persist in `data/user_vm_families.json` by default.

## Watermark

```lua
-- [Obfuscated using Lurith 4.2.3, yk you shouldn't be seeing this :) ]
```

Shebangs and Luau directives remain before the watermark.

## Final release gates

| Area | Result |
|---|---:|
| Release gates | 29/29 |
| Main benchmark correctness | 160/160 |
| Lua/Luau compatibility | 160/160 |
| Unit tests | 202/202 |
| Deterministic differential | 55/55 |
| Seeded grammar differential | 400/400 |
| Metamorphic matrix | 750/750 |
| Tamper detection | 73.2% → 73.2% |
| Benign tamper false positives | 0 |
| Maximum output increase | -0.01% (slightly smaller) |
| Sustained workload output increase | -0.01% (slightly smaller) |
| Maximum sustained runtime increase | 9.27% |
| Maximum sampled RSS increase | 1.75% |
| Final straightforward fixed constants | 0% |

The 9.27% sustained maximum occurs in the measured Luau normal workload; other fixed workload/config combinations were lower. Short process-startup timings use an absolute noise floor because sub-millisecond changes can produce misleading percentages.

## Compatibility and limits

Supported targets remain:

- Lua 5.1;
- Roblox Luau;
- `.lua`, `.luau`, and `.txt` inputs;
- uploaded files and public raw URLs.

Still deliberately conservative:

- capturing closures inside VM frames;
- recursive nested closures;
- bounded result-list expansion outside the supported call/table/assignment/return shapes;
- mixed/multiple indexed assignments;
- coroutine yielding through a VM frame;
- unrestricted Lua 5.2/5.3/5.4/LuaJIT compatibility;
- server-keyed function encryption;
- original-source runtime stack traces.

Keep secrets and privileged logic server-side.

## Deployment

Use the included `fly.toml` with one Fly Machine and the persistent `/data` volume. Set a globally unique app name before deploying. The non-secret defaults include:

```env
DEFAULT_CONFIG=normal
DEFAULT_VM_FAMILY=auto
VM_FAMILY_STORE_PATH=/data/user_vm_families.json
```

Keep the deployment at one Machine while JSON stores are in use. Continue using a newly reset Discord bot token only through Fly Secrets as `DISCORD_TOKEN`.
