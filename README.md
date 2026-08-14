# Lurith — Discord Lua/Luau Obfuscator

A Discord bot and local CLI that obfuscate **Lua 5.1** and **Roblox Luau** source. It uses original scope-aware transforms, a randomized literal VM, and an opt-in polymorphic statement VM rather than copying another obfuscator's internals.

## What it does

- `.obf [level]` with one attached `.lua`, `.luau`, or `.txt` file
- `.obf [level] <raw-url>` for a public raw HTTP(S) source URL
- `.cfg` lists protection levels
- `.cfg <level>` selects a persistent per-user default; `.cfg reset` restores the deployment default
- `.vmcfg <family>` selects `auto`, `classic`, `balanced`, `packed`, or `staged` VM structures
- Strict Luraph-style compatibility subset for JIT/no-virtualize wrappers and value macros
- Every command is DM-only; guild invocations are rejected before processing
- Generated artifacts are always returned as `*.lurith.txt`
- Levels: `low`, `normal`, `medium`, `high`, `very-high`
- A persistent 10-second per-user `.obf` cooldown and a bounded concurrent worker pool
- Killable per-job child processes with wall-clock, memory, token, nesting, literal, instruction, and output limits
- Tree-sitter concrete syntax analysis for Lua and Luau, with pre/post-transform validation
- Scope-aware renaming for locals, parameters, loop variables, upvalues, and local functions while preserving globals and property names
- Randomized literal bytecode, non-sequential handles, shuffled pools, decoder layouts, string fragmentation, caching, and decoy instructions
- Explicit `packed` family with lazy one-time varint decoding; auto/staged use table code by default
- Non-1:1 superinstructions that fuse common load/add/store and compare/jump sequences
- Conservative automatic virtualization of fully supported local functions at medium and higher levels
- Force/skip overrides through `--@lurith-vm` and `--@lurith-no-vm`
- Shared polymorphic statement VM with inline and staged/grouped-ALU execution organizations
- Configurable VM integrity verification over program bytecode, metadata, and runtime constants
- Finite medium/high/very-high VM numbers reuse protected literal strings and convert once at record construction
- Parser-backed opaque predicates and bounded state wrappers for eligible native statements
- Safe integer masking at stronger levels plus token-aware comment removal/minification
- SHA-256 output fingerprints in successful Discord replies
- Preserves Luau backtick interpolation and conservatively avoids Luau singleton type strings
- Never executes uploaded source and does not use `loadstring`, so generated code works in normal Roblox Luau environments
- URL downloader blocks private/local IPs, unsafe ports, oversized bodies, and redirect abuse

> This is not a full automatic whole-program commercial VM. It performs parser-backed scope transforms and compiles supported functions into a shared polymorphic VM. Complex closure capture, unrestricted multi-return propagation, coroutine yielding, and mixed indexed assignments remain deliberately conservative rather than being transformed incorrectly.

## Discord setup

1. Create an application and bot at the Discord Developer Portal.
2. In **Bot → Privileged Gateway Intents**, enable **Message Content Intent**.
3. Invite it with the `bot` scope and permissions: View Channels, Send Messages, Attach Files, Embed Links, Read Message History.
4. Install Python 3.11+ and run:

```bash
python -m venv .venv
source .venv/bin/activate              # Windows: .venv\Scripts\activate
pip install -r requirements.txt
export LURITH_TS_GRAMMAR_DIR="$PWD/.tree-sitter"
python scripts/bake_tree_sitter.py --cache-dir "$LURITH_TS_GRAMMAR_DIR"
cp .env.example .env
# Put your token in .env, then load it into the current shell:
set -a && source .env && set +a
python bot.py
```

The supplied public key is already in `.env.example`. A Discord **public key is not secret** and is used to verify incoming HTTP interactions. This prefix-command bot connects through Discord's Gateway, so it still requires `DISCORD_TOKEN`; the public key cannot replace the token. Never post or commit your bot token. If a token is ever pasted into chat, logs, or source control, reset it immediately in Developer Portal → Bot → Reset Token and replace the Fly secret.

Alternatively, `docker compose up -d --build` reads `.env` automatically and persists user config choices in the `lurith-data` Docker volume.

## One-command GitHub publishing

After installing Git and GitHub CLI, publish or update the project repository with:

```bash
python publish_to_github.py YOUR_GITHUB_NAME/YOUR_REPOSITORY --yes
```

The first run uses `gh auth login --web`; never paste a GitHub token into chat. The publisher excludes `.env`, data, caches, virtual environments, and ZIP files. See [`PUBLISHING.md`](PUBLISHING.md) for repository creation and protected-branch options.

## Deploying on Fly.io

[`fly.toml`](fly.toml) defines one always-on Fly Machine in Paris (`cdg`), a 1 GB persistent volume at `/data`, a 1 GB memory allocation, and HTTP liveness checks. Auto-stop is disabled because Discord Gateway traffic is outbound and must not be treated as web idleness.

### First deployment

1. Install `flyctl` from <https://fly.io/docs/flyctl/install/> and run `fly auth login`.
2. Choose a globally unique app name, replace `replace-with-your-unique-app-name` in `fly.toml`, and create the app:

```bash
fly apps create <app-name>
fly volumes create lurith_data --region cdg --size 1 --app <app-name>
```

3. Set a newly reset Discord token as a Fly secret without putting its value in a source file or shell-history line:

```bash
read -rsp "Discord token: " DISCORD_TOKEN; echo
fly secrets set DISCORD_TOKEN="$DISCORD_TOKEN" --app <app-name>
unset DISCORD_TOKEN
```

4. Deploy exactly one Machine:

```bash
fly deploy --ha=false --app <app-name>
fly scale count 1 --app <app-name>
```

5. Check startup and health:

```bash
fly logs --app <app-name>
fly status --app <app-name>
curl https://<app-name>.fly.dev/healthz
curl https://<app-name>.fly.dev/readyz
```

`/healthz` reports process liveness. `/readyz` returns HTTP 200 only after the Discord Gateway connection is ready.

### Persistent single-Machine state

The volume preserves:

```text
/data/user_configs.json
/data/user_vm_families.json
/data/cooldowns.json
/data/blacklist.json
/data/usage_stats.json
```

Keep the deployment at one Machine. Fly volumes are local and Lurith's small JSON stores are intentionally single-writer; adding Machines without replacing the stores with a shared database would create divergent state. The supplied machine has 1 GB RAM while each isolated obfuscation child remains limited to 320 MiB and 60 seconds.

The container starts only long enough as root to fix ownership on a newly mounted volume, then clears supplementary groups, switches to UID/GID 10001, and execs the bot. Source and parser files remain read-only to that runtime user. `DISCORD_TOKEN` belongs only in Fly Secrets, never in `fly.toml`, `.env` committed to Git, logs, or chat.

### Baked parser reliability

The Docker build runs `scripts/bake_tree_sitter.py`, which downloads Lua and Luau grammar binaries into `/opt/lurith/tree-sitter`, verifies both with parse fixtures, and records SHA-256 hashes in `lurith-grammars.json`.

At runtime, `syntax.py` loads those `.so` files directly through `ctypes`. It does not call `tree_sitter_language_pack.get_language()` and has no runtime download path. The bot verifies both parsers before connecting to Discord. Missing, corrupted, ABI-incompatible, or syntactically failing grammars stop the deployment/job with a clear error.

## Commands

```text
.cfg
.cfg high
.cfg very-high
.cfg reset
.vmcfg
.vmcfg packed
.vmcfg reset
.status
.ping
.whoami
.owner                       # owner only
.obf                         + attach source.lua
.obf medium classic          + attach source.luau
.obf high packed https://example.com/raw/script.lua
```

A level passed to `.obf` overrides the user's selected default for that request.

| Level | Behavior |
|---|---|
| low | Validates syntax, preserves formatting/comments, VM-protects strings of 8+ bytes |
| normal | Adds local renaming and light VM profile variation with low overhead |
| medium | Adds VM profile families, cached integrity, safe auto-VM, and light native opaque predicates |
| high | Adds broader auto-VM plus native opaque predicates and occasional bounded state wrappers |
| very-high | Maximum VM variation, broadest safe selection, denser native-flow transforms, and per-call integrity |

VM families select existing interpreter structures independently of the level's candidate-selection and verification schedule:

| VM family | Structure | Requirement |
|---|---|---|
| auto | Existing config-selected randomized profile | Any |
| classic | Linear dispatcher, table code, rolling formula | Any |
| balanced | Binary dispatcher, table code, Fletcher formula | Normal+ |
| packed | Bucket dispatcher, packed code, Fletcher formula | High+ |
| staged | Two-state fetch/execute plus grouped ALU and table-code bucket runtime | High+ |

See [`docs/VM_CONFIGURATION.md`](docs/VM_CONFIGURATION.md) for source directives, CLI usage, Discord persistence, supported compatibility macros, and explicit limitations.

## Watermark

Every output begins with:

```lua
-- [Obfuscated using Lurith 4.2.3, yk you shouldn't be seeing this :) ]
```

A shebang or Luau mode directive such as `--!strict` remains before the watermark when required for correct behavior. Re-obfuscating a file replaces the old Lurith watermark instead of stacking duplicates. This requested product watermark is intentionally the one stable Lurith fingerprint; runtime VM structures behind it remain randomized.

## Automatic function selection

Medium, high, and very-high configs score named local functions before attempting VM lowering. Loops, branches, constants, and overall size increase protection value; calls, nested functions, and varargs increase estimated runtime overhead.

- `medium`: minimum score 24, maximum estimated overhead 55
- `high`: minimum score 14, maximum estimated overhead 85
- `very-high`: minimum score 8, maximum estimated overhead 130

The complete function is then compiled and validated as IR before it is selected. If cost or correctness checks fail, automatic mode leaves the function unchanged. It never emits a partially lowered function.

Use `--@lurith-vm` immediately above a function to force VM compilation and receive a clear error if it is unsupported. Use `--@lurith-no-vm` to prevent automatic selection. Use `--@lurith-hot` for known per-frame or high-frequency functions that should remain native for performance.

## Forced function VM

Place `--@lurith-vm` immediately above a named local function to force its supported statements into randomized VM bytecode:

```lua
--@lurith-vm
local function calculateScore(base: number, multiplier: number): number
    local score = 17
    for index = 1, multiplier do
        score += base
    end
    if score > 100 then
        score = 100
    end
    return score
end
```

Currently supported inside an annotated function:

- Parameters, local declarations, shadowing, and simultaneous scalar assignments
- Lua assignments and Luau compound assignments
- `if`/`elseif`/`else`, `while`, `repeat`, numeric `for`, and safe generic `for`
- `break` and Luau `continue`
- Reads and single-target writes for outer upvalues/globals through getter/setter frames
- Direct calls, method calls, fixed arguments, trailing multi-result arguments in multi-value lists, and common vararg forwarding
- Bracket and dot table reads
- Table constructors with list, named, computed, and trailing expanded fields
- Single-target bracket and dot table writes
- Up to four fixed return expressions, trailing call expansion, native tail-return propagation, and direct vararg returns
- Conservative nested functions that do not capture VM locals or recursively reference themselves
- Number/string/boolean/nil literals and parentheses
- Unary `-`, `not`, and `#`
- `+`, `-`, `*`, `/`, `%`, `^`, `..`, comparisons, and short-circuit `and`/`or`
- One shared randomized interpreter with separate randomized program records for all annotated functions

The VM rejects generic iterators with unsupported or expanding initializer shapes or more than four loop variables; mixed/multiple indexed assignment targets; nested closures that capture VM locals or recurse; mixed fixed-plus-vararg returns; a multi-return call used as the only argument to another call; and coroutine yielding. Rejection includes a source location instead of silently changing semantics. Unannotated functions continue through the normal scope-aware path. Legacy `--@luaminator-*` controls and the old `--@aegis-vm` marker remain input-only compatibility aliases and are removed from generated output.

## Polymorphic VM profiles

Each protected output selects a runtime profile. Depending on config and random seed, profiles vary:

- Linear, balanced binary-tree, or bucketed two-stage dispatch
- `while` or `repeat` execution loops
- Block or immediately-invoked-function prelude topology
- Upward or downward stacks with randomized origins
- Raw or affine-encoded opcodes
- Raw or affine-encoded operands and jump targets
- Sequential or affine-mapped local-register files
- Numeric-table or varint-packed program storage
- Config-scaled superinstruction fusion
- Random program-record field permutations
- Positive, negative, or large program-handle ranges
- Underscore, confusable, or mixed-alphanumeric generated names
- Rolling or two-lane Fletcher-style integrity families
- Randomized opaque runtime error tokens
- Direct-return, parenthesized-return, or local-result wrappers

The profile is selected once per output. Explicit VM annotations are removed after lowering so low-level configs do not leak the marker as a runtime signature.

## Safe emission hardening

Higher profiles mix decimal and hexadecimal integer forms in bootstrap/runtime metadata, vary whitespace and prelude topology, and use the existing confusable/mixed identifier styles. Emission always remains valid Lua 5.1/Luau; Lurith does not intentionally generate malformed escapes or infinite-line parser abuse just to crash formatters.

## Packed programs and superinstructions

The explicit `packed` family replaces numeric instruction tables with base-128 varint blobs. The compiler validates the encoded bytecode, packs it, immediately round-trips it in Python, and emits a decoder that reconstructs the word array on first use and caches it. Integrity checks run over the reconstructed encoded words.

The IR optimizer can also fuse common sequences:

```text
GET_LOCAL + CONST + ADD + SET_LOCAL  → ADD_LOCAL_CONST_SET
GET_LOCAL + GET_LOCAL + ADD + SET_LOCAL → ADD_LOCALS_SET
GET_LOCAL + CONST + EQ + JFALSE_POP → JNE_LOCAL_CONST
```

These remove a clean one-source-operation-per-dispatch relationship. They do not make runtime extraction impossible; the decoder and fused handlers still ship with the client.

Medium and higher profiles also add unused plausible dispatcher opcodes. They are never emitted into valid program streams; if reached after tampering, they terminate through randomized opaque failures. Lurith intentionally avoids non-terminating traps that could hang legitimate clients.

## Native control-flow pass

Statements that remain outside the generated VM can receive parser-backed wrappers at medium and higher levels. The pass only targets statement-level assignments, Luau updates, and function-call statements. It never wraps local declarations, returns, labels, breaks, or nested expression calls.

Two transforms are available:

- **Opaque predicate wrapper:** executes the original statement behind a randomized arithmetic condition that is always true.
- **Bounded state wrapper:** places one statement in a small `do`/`repeat` state block with a guaranteed exit.

Generated VM runtime bytes are excluded from this pass. Every transformed result is reparsed before identifier/literal passes continue. These transforms are basic structural noise, not a claim of irreversible control-flow protection; a capable optimizer can simplify them.

## Optional Roblox capability assertion

Disabled by default. Enable locally with:

```bash
python cli.py input.luau --dialect luau --environment-assertions roblox
```

Or for the hosted bot with `LURITH_ENVIRONMENT_ASSERTIONS=roblox`. The generated check only requires `game`, `workspace`, and `task` to be present and fails with an opaque token. It does not use the debug library or attempt unreliable proxy/debugger detection.

## VM integrity checks

Medium, high, and very-high configs bind each wrapper to its program with a random guard token and checksum VM bytecode, frame metadata, sentinel positions, strings, and canonicalized numeric constants:

- `medium` performs the full check on first call, caches it, and still checks decoded-code/constant canaries on every call.
- `high` performs the first full check and then repeats full verification on a randomized deterministic subset of calls; canaries run every call.
- `very-high` performs full verification on every call in addition to canary checks.
- Integrity-enabled profiles also enforce function-handle presence, instruction-word entry state, NaN-safe parameter-frame consistency, and fixed `CONST` stack transitions.
- Changing only a wrapper handle/guard, sampled cached word, protected constant, or record metadata stops before dispatch when the configured verification schedule covers it.
- Failures use randomized opaque error tokens rather than a stable product string.

This is an integrity tripwire, not cryptographic DRM. Because the verifier and expected checksum are shipped with client-side code, a determined attacker can patch both. It detects accidental edits and raises the cost of straightforward bytecode or constant modification, but server-authoritative logic remains the only reliable place for secrets.

## DM-only operation

All commands must be sent directly to the bot. Guild invocations are rejected before cooldowns, downloads, or obfuscation begin. Results are returned in the same DM as `name.lurith.txt`; Lurith never posts protected artifacts in a server channel.

## Owner controls

The default owner is Discord user ID `1271121429295005776`, configurable through `BOT_OWNER_ID`.

```text
.owner
.blacklist <user-id-or-mention> [reason]
.unblacklist <user-id-or-mention>
.blacklists
.userinfo <user-id-or-mention>
.setusercfg <user-id-or-mention> <level>
.setuservm <user-id-or-mention> <family>
.resetcooldown <user-id-or-mention>
.ownerstats
.clearstats confirm
```

Blacklist entries, cooldowns, aggregate usage counters, and per-user configs persist under `/data` on the Fly volume. Raw source, URLs, and Discord tokens are never stored in usage statistics. The configured owner cannot blacklist themselves.

## Local CLI

```bash
python cli.py input.lua --config high --vm-family balanced --dialect lua51
python cli.py game.luau -o game.lurith.txt -c very-high --vm-family packed -d luau
```

`--seed` exists only for reproducible tests. Production calls use system randomness.

## Correctness pipeline

Lurith now exposes an ordered pass plan:

```text
parse → validate-input → normalize-watermark → lower-function-vm
→ optimize-ir → validate-ir → encode-bytecode → validate-bytecode
→ optional varint pack + round-trip validation
→ obfuscate-native-flow → validate-native-flow → rename-locals
→ protect-literals → mask-integers → strip-comments → minify
→ emit → validate-output
```

IR validation checks operand shapes, constant/local/external indexes, marked labels, stack underflow, conflicting stack depths at control-flow joins, and reachable fallthrough. Encoded-bytecode validation then checks opcode collisions, truncation, operand decoding, and jump targets that do not land on instruction boundaries.

Forced VM failures include exact source ranges, a source excerpt, a construct-specific suggestion, and advice to use automatic native fallback.

The compiler is split into focused modules:

```text
function_vm.py       orchestration and compatibility facade
vm_lowering.py       CST-to-IR lowering
vm_runtime.py        polymorphic Lua runtime emission
vm_integrity.py      integrity material and checksums
vm_types.py          shared VM result/program types
vm_common.py         shared lowering/emission helpers
candidate_analysis.py automatic-selection cost model
vm_schema.py         instruction definitions
vm_validate.py       IR and encoded-bytecode validation
```

## Tests

After installing `requirements.txt`, run:

```bash
python -m unittest discover -s tests -v
```

The suite covers lexing, IR assembly, Lua/Luau syntax analysis, scope-aware renaming, literal/statement VMs, integrity tripwires, private DM delivery, URL safety, persistence, bot helpers, and configuration levels. If a `lua` executable is installed, it also runs an end-to-end semantics test.

Run the full correctness/performance corpus across every config and both runtimes:

```bash
export LURITH_TS_GRAMMAR_DIR=.tree-sitter
python benchmark_suite.py \
  --lua51 /path/to/lua5.1 \
  --luau /path/to/luau \
  --compare benchmarks/baselines/4.2.2/benchmark.json
```

Run deterministic tamper classification against the frozen baseline:

```bash
python tamper_benchmark.py \
  --candidate \
  --lua51 /path/to/lua5.1 \
  --luau /path/to/luau \
  --compare benchmarks/baselines/4.2.2/tamper.json
```

Crashes are reported separately and never counted as successful tamper detection. See [`benchmarks/README.md`](benchmarks/README.md) for all benchmark commands and metric definitions.

Run deterministic differential tests against real PUC Lua 5.1 and official Luau binaries:

```bash
python differential.py --lua51 /path/to/lua5.1 --luau /path/to/luau
```

Run seeded grammar-style fuzzing:

```bash
python fuzz_differential.py --lua51 /path/to/lua5.1 --luau /path/to/luau --cases 1000 --seed 1337
```

Run the fixed metamorphic matrix across all 15 profile combinations:

```bash
python metamorphic_benchmark.py --lua51 /path/to/lua5.1 --luau /path/to/luau
```

Measure compilation time, output size, runtime overhead, peak memory, IR instructions, and bytecode words:

```bash
python profile_performance.py --runtime /path/to/lua5.1 --dialect lua51 --iterations 10
```

Audit an output for known stable recovery anchors:

```bash
python audit_output.py script.lurith.txt --strict
python audit_output.py script.lurith.txt --json
```

Documentation: [`ARCHITECTURE`](docs/ARCHITECTURE.md), [`SECURITY`](docs/SECURITY.md), [`VM CONFIGURATION`](docs/VM_CONFIGURATION.md), [`TESTING`](docs/TESTING.md), [`RELEASE CHECKS`](docs/RELEASE_CHECKS.md), and [`PERFORMANCE`](docs/PERFORMANCE.md).

For a quick compilation/size-only benchmark:

```bash
python benchmark.py --iterations 20
```

## Operational limits and notes

- Attachments and raw-URL inputs are capped at 5 MiB; output remains capped at 7.5 MB for reliable Discord delivery.
- Large inputs can exceed the output cap at stronger configs; Lurith fails clearly instead of posting a partial file.
- `.obf` allows one request per user every 10 seconds, persisted in `data/cooldowns.json` by default.
- Obfuscation runs in a killable child process; the Fly configuration uses a 60-second wall limit and 320 MiB child address-space limit.
- User config selections persist atomically in `data/user_configs.json` by default.
- URL downloads allow only public HTTP/HTTPS destinations on ports 80/443 and reject HTML pages.
- Parser loading and Luau syntax failures are blocking. Lurith never silently ships output with VM passes disabled.
- Low-level transformation is not a security boundary. Keep secrets and privileged logic on a server rather than shipping them in client-side Lua.
- Generated output is randomized and can be significantly larger/slower at higher levels.
- Use only on code you own or have permission to modify.
