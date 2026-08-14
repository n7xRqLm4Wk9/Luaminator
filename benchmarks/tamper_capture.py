from __future__ import annotations

import contextlib
import hashlib
import random
import re
from dataclasses import dataclass, field, replace
from typing import Any
from unittest.mock import patch

import lurith.function_vm as function_vm_module
import lurith.vm_runtime as vm_runtime_module
from lurith import get_config
from lurith.function_vm import virtualize_annotated_functions
from lurith.syntax import require_valid_syntax
from lurith.vm_profile import VmProfile
from lurith.vm_types import CompiledFunction, FunctionVmResult

TAMPER_SOURCE = """--@lurith-vm
local function target(value)
    local label = "guarded"
    local separator = ":"
    local total = value + 7
    for index = 1, 3 do
        total = total + index
    end
    if total > 30 then
        total = total - 4
    end
    return label .. separator .. total
end
print(target(5), target(8), target(2))
"""
TAMPER_EXPECTED_STDOUT = "guarded:18\tguarded:21\tguarded:15\n"


@dataclass(frozen=True, slots=True)
class TamperScenario:
    scenario_id: str
    config: str
    seed: int
    purpose: str
    vm_family: str = "auto"
    packed_override: bool | None = None


SCENARIOS = (
    TamperScenario("low-table-direct", "low", 421_100, "integrity off; fixed table/direct baseline"),
    TamperScenario("normal-table-closure", "normal", 421_102, "integrity off; permuted closure bootstrap"),
    TamperScenario("medium-bucket-table", "medium", 421_105, "once integrity; bucket/table profile"),
    TamperScenario(
        "high-bucket-packed",
        "high",
        421_100,
        "sampled integrity; bucket/state/packed profile",
        packed_override=True,
    ),
    TamperScenario(
        "very-high-linear-packed",
        "very-high",
        421_102,
        "always integrity; linear/direct/packed profile",
        packed_override=True,
    ),
)


@dataclass(slots=True)
class CapturedVm:
    scenario: TamperScenario
    dialect: str
    result: FunctionVmResult | None = None
    profile: VmProfile | None = None
    functions: list[CompiledFunction] = field(default_factory=list)
    opcodes: dict[str, int] = field(default_factory=dict)
    manifest_opcodes: dict[str, int] = field(default_factory=dict)
    records: list[tuple[CompiledFunction, str]] = field(default_factory=list)
    programs_name: str | None = None
    run_name: str | None = None
    prelude: str | None = None
    bootstrap_lines: list[str] = field(default_factory=list)
    expected_manifest: int | None = None
    anti_tamper_mode: str = "off"

    @property
    def function(self) -> CompiledFunction:
        if len(self.functions) != 1:
            raise ValueError(f"expected exactly one captured function, got {len(self.functions)}")
        return self.functions[0]

    @property
    def record_source(self) -> str:
        if len(self.records) != 1:
            raise ValueError(f"expected exactly one captured record, got {len(self.records)}")
        return self.records[0][1]

    @property
    def source(self) -> str:
        if self.result is None:
            raise ValueError("VM result was not captured")
        return self.result.source

    @property
    def source_sha256(self) -> str:
        return hashlib.sha256(self.source.encode("utf-8")).hexdigest()

    @property
    def stored_opcodes(self) -> dict[str, int]:
        profile = self.require_profile()
        return {name: profile.encode_opcode(value) for name, value in self.opcodes.items()}

    def require_profile(self) -> VmProfile:
        if self.profile is None:
            raise ValueError("VM profile was not captured")
        return self.profile


@dataclass(frozen=True, slots=True)
class RuntimeNames:
    programs: str
    program: str
    index: str
    code: str
    constants: str
    locals: str
    stack: str
    instruction_pointer: str
    stack_pointer: str
    opcode: str
    decoder: str | None


def capture_vm(
    scenario: TamperScenario,
    dialect: str,
    source: str = TAMPER_SOURCE,
) -> CapturedVm:
    config = get_config(scenario.config)
    tree = require_valid_syntax(source, dialect)
    capture = CapturedVm(scenario=scenario, dialect=dialect, anti_tamper_mode=config.anti_tamper_mode)
    original_runtime = function_vm_module._render_shared_runtime

    def capture_runtime(
        rng: Any,
        used: set[str],
        functions: list[CompiledFunction],
        opcodes: dict[str, int],
        profile: VmProfile,
        anti_tamper_mode: str,
    ) -> tuple[str, str]:
        capture.profile = profile
        capture.functions = list(functions)
        capture.opcodes = dict(opcodes)
        original_bootstrap = vm_runtime_module.render_bootstrap

        def capture_bootstrap(
            bootstrap_rng: Any,
            bootstrap_used: set[str],
            bootstrap_profile: VmProfile,
            records: list[tuple[CompiledFunction, str]],
            manifest_opcodes: dict[str, int],
            programs_name: str,
            opaque_error: str,
        ) -> Any:
            capture.records = list(records)
            capture.manifest_opcodes = dict(manifest_opcodes)
            capture.programs_name = programs_name
            result = original_bootstrap(
                bootstrap_rng,
                bootstrap_used,
                bootstrap_profile,
                records,
                manifest_opcodes,
                programs_name,
                opaque_error,
            )
            capture.bootstrap_lines = list(result.lines)
            capture.expected_manifest = result.expected_manifest
            return result

        with patch.object(vm_runtime_module, "render_bootstrap", capture_bootstrap):
            run_name, prelude = original_runtime(
                rng,
                used,
                functions,
                opcodes,
                profile,
                anti_tamper_mode,
            )
        capture.run_name = run_name
        capture.prelude = prelude
        return run_name, prelude

    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.object(function_vm_module, "_render_shared_runtime", capture_runtime))
        if scenario.packed_override is not None:
            original_profile_factory = function_vm_module.create_vm_profile

            def create_profile(rng: Any, level: int, family: str = "auto") -> VmProfile:
                return replace(
                    original_profile_factory(rng, level, family),
                    packed_bytecode=scenario.packed_override,
                )

            stack.enter_context(patch.object(function_vm_module, "create_vm_profile", create_profile))
        capture.result = virtualize_annotated_functions(
            source,
            tree,
            random.Random(scenario.seed),
            anti_tamper_mode=config.anti_tamper_mode,
            polymorphism_level=config.vm_polymorphism_level,
            superinstruction_level=config.superinstruction_level,
            vm_family=scenario.vm_family,
        )

    if capture.result.virtualized_functions != 1:
        raise RuntimeError(
            f"scenario {scenario.scenario_id}/{dialect} virtualized "
            f"{capture.result.virtualized_functions} functions instead of one"
        )
    capture.require_profile()
    _ = capture.function
    _ = capture.record_source
    runtime_names(capture)
    return capture


def runtime_names(capture: CapturedVm) -> RuntimeNames:
    prelude = capture.prelude
    programs = capture.programs_name
    profile = capture.require_profile()
    if prelude is None or programs is None:
        raise ValueError("runtime prelude was not captured")

    program_match = re.search(
        rf"local ([A-Za-z_][A-Za-z0-9_]*)={re.escape(programs)}\[([A-Za-z_][A-Za-z0-9_]*)\]",
        prelude,
    )
    if program_match is None:
        raise ValueError("unable to identify runtime program lookup")
    program, index = program_match.groups()
    code_field = profile.record_index("code")
    constants_field = profile.record_index("constants")
    code_match = re.search(
        rf"local ([A-Za-z_][A-Za-z0-9_]*),([A-Za-z_][A-Za-z0-9_]*)="
        rf"{re.escape(program)}\[{code_field}\],{re.escape(program)}\[{constants_field}\]",
        prelude,
    )
    if code_match is None:
        raise ValueError("unable to identify runtime code/constants lookup")
    code, constants = code_match.groups()
    frame_match = re.search(
        r"local ([A-Za-z_][A-Za-z0-9_]*), ([A-Za-z_][A-Za-z0-9_]*)=\{\},\{\}",
        prelude,
    )
    if frame_match is None:
        raise ValueError("unable to identify runtime local/stack frames")
    locals_name, stack = frame_match.groups()
    state_match = re.search(
        r"local ([A-Za-z_][A-Za-z0-9_]*),([A-Za-z_][A-Za-z0-9_]*)=1,(-?\d+)",
        prelude,
    )
    if state_match is None:
        raise ValueError("unable to identify runtime instruction/stack pointers")
    instruction_pointer, stack_pointer, _ = state_match.groups()
    opcode_candidates = list(
        re.finditer(
            rf"(?:local )?([A-Za-z_][A-Za-z0-9_]*)={re.escape(code)}\[{re.escape(instruction_pointer)}\];"
            rf"{re.escape(instruction_pointer)}={re.escape(instruction_pointer)}\+1",
            prelude,
        )
    )
    if not opcode_candidates:
        raise ValueError("unable to identify runtime opcode variable")
    opcode = max(
        opcode_candidates,
        key=lambda match: prelude.count(match.group(1) + "==") + prelude.count(match.group(1) + "<"),
    ).group(1)
    decoder = None
    if profile.packed_bytecode:
        decoder_match = re.search(
            rf"{re.escape(code)}=([A-Za-z_][A-Za-z0-9_]*)\({re.escape(code)}\);"
            rf"{re.escape(program)}\[{code_field}\]={re.escape(code)}",
            prelude,
        )
        if decoder_match is None:
            raise ValueError("unable to identify packed-code decoder")
        decoder = decoder_match.group(1)
    return RuntimeNames(
        programs=programs,
        program=program,
        index=index,
        code=code,
        constants=constants,
        locals=locals_name,
        stack=stack,
        instruction_pointer=instruction_pointer,
        stack_pointer=stack_pointer,
        opcode=opcode,
        decoder=decoder,
    )
