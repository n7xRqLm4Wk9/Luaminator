from __future__ import annotations

from dataclasses import dataclass

from .vm import RandomLike
from .vm_common import _random_name
from .vm_packing import pack_words
from .vm_profile import VmProfile
from .vm_types import CompiledFunction


@dataclass(frozen=True, slots=True)
class BootstrapResult:
    lines: list[str]
    expected_manifest: int


def _zigzag(value: int) -> int:
    return value * 2 if value >= 0 else -value * 2 - 1


def _manifest_values(
    functions: list[CompiledFunction],
    opcodes: dict[str, int],
    profile: VmProfile,
) -> list[int]:
    values = [*profile.bootstrap_canaries, *sorted(opcodes.values())]
    for function in functions:
        encoded_handle = (_zigzag(function.handle) + profile.bootstrap_offset) % profile.bootstrap_modulus
        stored_code_length = len(pack_words(function.code)) if profile.packed_bytecode else len(function.code)
        values.extend(
            (
                encoded_handle,
                function.guard_token,
                stored_code_length,
                len(function.program.constants),
                len(function.sentinel_words),
                len(function.constant_canaries),
            )
        )
    return values


def _manifest_checksum(values: list[int], profile: VmProfile) -> int:
    result = profile.bootstrap_seed % profile.bootstrap_modulus
    for index, value in enumerate(values, 1):
        result = (result * profile.bootstrap_multiplier + value + index) % profile.bootstrap_modulus
    return result


def render_bootstrap(
    rng: RandomLike,
    used: set[str],
    profile: VmProfile,
    records: list[tuple[CompiledFunction, str]],
    opcodes: dict[str, int],
    programs_name: str,
    opaque_error: str,
) -> BootstrapResult:
    data_name = _random_name(rng, used, profile)
    canary_name = _random_name(rng, used, profile)
    opcode_name = _random_name(rng, used, profile)
    output_name = _random_name(rng, used, profile)
    entry_name = _random_name(rng, used, profile)
    hash_name = _random_name(rng, used, profile)
    position_name = _random_name(rng, used, profile)
    mix_name = _random_name(rng, used, profile)
    encoded_name = _random_name(rng, used, profile)
    zigzag_name = _random_name(rng, used, profile)
    handle_name = _random_name(rng, used, profile)
    init_name = _random_name(rng, used, profile)
    state_name = _random_name(rng, used, profile)

    def number(value: int) -> str:
        return profile.lua_integer(value, rng)

    data_entries = []
    for function, record in records:
        encoded_handle = (_zigzag(function.handle) + profile.bootstrap_offset) % profile.bootstrap_modulus
        data_entries.append(f"{{{number(encoded_handle)},{record}}}")
    data_source = "{" + ",".join(data_entries) + "}"
    canary_source = "{" + ",".join(number(value) for value in profile.bootstrap_canaries) + "}"
    opcode_source = "{" + ",".join(number(value) for value in sorted(opcodes.values())) + "}"
    record_functions = [function for function, _ in records]
    expected = _manifest_checksum(_manifest_values(record_functions, opcodes, profile), profile)

    code_field = profile.record_index("code")
    constants_field = profile.record_index("constants")
    guard_field = profile.record_index("guard")
    sentinels_field = profile.record_index("sentinels")
    constant_canaries_field = profile.record_index("constant_canaries")
    validation = [
        f"local {hash_name},{position_name}={number(profile.bootstrap_seed)},0",
        (
            f"local function {mix_name}(value){position_name}={position_name}+1;"
            f"{hash_name}=({hash_name}*{number(profile.bootstrap_multiplier)}+value+{position_name})"
            f"%{number(profile.bootstrap_modulus)} end"
        ),
        f"for i=1,#{canary_name} do {mix_name}({canary_name}[i]) end",
        f"for i=1,#{opcode_name} do {mix_name}({opcode_name}[i]) end",
        f"for i=1,#{data_name} do",
        f"local {entry_name}={data_name}[i]",
        f"{mix_name}({entry_name}[1])",
        f"{mix_name}({entry_name}[2][{guard_field}])",
        f"{mix_name}(#{entry_name}[2][{code_field}])",
        f"{mix_name}(#{entry_name}[2][{constants_field}])",
        f"{mix_name}(#{entry_name}[2][{sentinels_field}]/2)",
        f"{mix_name}(#{entry_name}[2][{constant_canaries_field}]/3)",
        "end",
        f"if {hash_name}~={number(expected)} then error({opaque_error},0) end",
    ]
    reconstruct = [
        f"for i=1,#{data_name} do",
        f"local {entry_name}={data_name}[i]",
        f"local {encoded_name}={entry_name}[1]",
        (
            f"local {zigzag_name}=({encoded_name}-{number(profile.bootstrap_offset)})"
            f"%{number(profile.bootstrap_modulus)}"
        ),
        (
            f"local {handle_name};if {zigzag_name}%2==0 then {handle_name}={zigzag_name}/2 "
            f"else {handle_name}=-({zigzag_name}+1)/2 end"
        ),
        f"{output_name}[{handle_name}]={entry_name}[2]",
        "end",
    ]

    common = [
        f"local {data_name}={data_source}",
        f"local {canary_name}={canary_source}",
        f"local {opcode_name}={opcode_source}",
    ]
    if profile.bootstrap_shape == "iife":
        lines = [
            *common,
            f"local {programs_name}=(function()",
            f"local {output_name}={{}}",
            *validation,
            *reconstruct,
            f"return {output_name}",
            "end)()",
        ]
    elif profile.bootstrap_shape == "closure":
        lines = [
            *common,
            f"local function {init_name}()",
            f"local {output_name}={{}}",
            *validation,
            *reconstruct,
            f"return {output_name}",
            "end",
            f"local {programs_name}={init_name}();{init_name}=nil",
        ]
    elif profile.bootstrap_shape == "state":
        start_state = rng.randint(10_000, 500_000)
        build_state = start_state + rng.randint(3, 997)
        end_state = build_state + rng.randint(3, 997)
        lines = [
            *common,
            f"local {programs_name}, {state_name}={{}},{number(start_state)}",
            "repeat",
            f"if {state_name}=={number(start_state)} then",
            *validation,
            f"{state_name}={number(build_state)}",
            f"elseif {state_name}=={number(build_state)} then",
            f"local {output_name}={programs_name}",
            *reconstruct,
            f"{state_name}={number(end_state)}",
            "end",
            f"until {state_name}=={number(end_state)}",
        ]
    else:
        lines = [
            *common,
            f"local {programs_name};do",
            f"local {output_name}={{}}",
            *validation,
            *reconstruct,
            f"{programs_name}={output_name}",
            "end",
        ]
    return BootstrapResult(lines, expected)
