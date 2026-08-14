from __future__ import annotations

import re
from typing import Any

from .candidate_analysis import analyze_candidate
from .ir import Instruction
from .vm import RandomLike
from .vm_common import _parameter_nodes, _random_name, _walk
from .vm_integrity import _constant_canary
from .vm_lowering import _FunctionCompiler
from .vm_optimize import optimize_program_ir
from .vm_packing import BytecodePackingError, pack_words, validate_packed_round_trip
from .vm_profile import create_vm_profile
from .vm_runtime import _render_shared_runtime
from .vm_schema import ALL_INSTRUCTIONS, DYNAMIC_RESULT_INSTRUCTIONS
from .vm_types import CompiledFunction, FunctionVmError, FunctionVmResult
from .vm_validate import VmValidationError, validate_encoded_bytecode, validate_program_ir

_ANNOTATION = re.compile(rb"^--\s*@(lurith|luaminator|aegis)-vm(?:\s.*)?$")
_NO_VM_ANNOTATION = re.compile(rb"^--\s*@(lurith|luaminator)-no-vm(?:\s.*)?$")
_HOT_ANNOTATION = re.compile(rb"^--\s*@(lurith|luaminator)-hot(?:\s.*)?$")


def virtualize_annotated_functions(
    source: str,
    tree: Any,
    rng: RandomLike,
    *,
    max_instructions: int = 100_000,
    anti_tamper_mode: str = "off",
    polymorphism_level: int = 0,
    auto_virtualize_min_nodes: int = 0,
    auto_virtualize_max_overhead: int = 0,
    superinstruction_level: int = 0,
    vm_family: str = "auto",
) -> FunctionVmResult:
    if anti_tamper_mode not in {"off", "once", "sampled", "always"}:
        raise ValueError("anti_tamper_mode must be 'off', 'once', 'sampled', or 'always'")
    encoded = source.encode("utf-8")
    used_names = {
        encoded[node.start_byte : node.end_byte].decode("utf-8", "replace")
        for node in _walk(tree.root_node)
        if node.type == "identifier"
    }
    candidates: list[tuple[list[str], bool, Any, bool, tuple[int, int] | None]] = []
    candidate_body_ranges: list[tuple[int, int]] = []

    for node in _walk(tree.root_node):
        if node.type != "function_declaration":
            continue
        annotation = node.prev_named_sibling
        annotation_text = b""
        annotation_adjacent = False
        if annotation is not None and annotation.type == "comment":
            annotation_text = encoded[annotation.start_byte : annotation.end_byte].strip()
            gap = encoded[annotation.end_byte : node.start_byte]
            annotation_adjacent = gap.count(b"\n") <= 1
        forced = annotation_adjacent and _ANNOTATION.fullmatch(annotation_text) is not None
        disabled = annotation_adjacent and (
            _NO_VM_ANNOTATION.fullmatch(annotation_text) is not None
            or _HOT_ANNOTATION.fullmatch(annotation_text) is not None
        )
        if disabled:
            continue
        if any(start <= node.start_byte < end for start, end in candidate_body_ranges):
            if forced:
                raise FunctionVmError("Nested overlapping @lurith-vm annotations are not supported.")
            continue
        if not forced and auto_virtualize_min_nodes <= 0:
            continue

        name = node.child_by_field_name("name")
        parameters_node = node.child_by_field_name("parameters")
        body = node.child_by_field_name("body")
        declaration_prefix = encoded[node.start_byte : name.start_byte].lstrip() if name is not None else b""
        valid_shape = (
            name is not None
            and name.type == "identifier"
            and parameters_node is not None
            and body is not None
            and declaration_prefix.startswith(b"local")
        )
        if not valid_shape:
            if forced:
                raise FunctionVmError("@lurith-vm supports named local functions only.")
            continue
        if not forced:
            candidate_score = analyze_candidate(body)
            if not candidate_score.eligible(auto_virtualize_min_nodes, auto_virtualize_max_overhead):
                continue
        has_vararg = any(item.type == "vararg_expression" for item in _walk(parameters_node))
        parameter_nodes = _parameter_nodes(parameters_node)
        parameters = [encoded[item.start_byte : item.end_byte].decode("utf-8") for item in parameter_nodes]
        annotation_range = (annotation.start_byte, annotation.end_byte) if forced else None
        candidates.append((parameters, has_vararg, body, forced, annotation_range))
        candidate_body_ranges.append((body.start_byte, body.end_byte))

    if not candidates:
        return FunctionVmResult(source, 0, None, 0, 0, 0, 0, 0, 0)

    profile = create_vm_profile(rng, polymorphism_level, vm_family)
    opcode_limit = profile.opcode_encoding.modulus - 1 if profile.opcode_encoding is not None else 239
    opcode_candidates = list(range(3, opcode_limit))
    established_instructions = [
        instruction for instruction in ALL_INSTRUCTIONS if instruction not in DYNAMIC_RESULT_INSTRUCTIONS
    ]
    established_values = rng.sample(opcode_candidates, len(established_instructions))
    used_opcode_values = set(established_values)
    remaining_values = [value for value in opcode_candidates if value not in used_opcode_values]
    dynamic_instructions = [
        instruction for instruction in ALL_INSTRUCTIONS if instruction in DYNAMIC_RESULT_INSTRUCTIONS
    ]
    dynamic_values = remaining_values[: len(dynamic_instructions)]
    opcodes = dict(zip(established_instructions, established_values, strict=True))
    opcodes.update(dict(zip(dynamic_instructions, dynamic_values, strict=True)))
    stored_opcodes = {instruction: profile.encode_opcode(value) for instruction, value in opcodes.items()}
    used_handles: set[int] = set()
    functions: list[CompiledFunction] = []
    annotation_ranges: list[tuple[int, int]] = []
    automatically_virtualized = 0
    total_instructions = 0
    total_ir_instructions = 0
    total_fused_instructions = 0
    for parameters, has_vararg, body, forced, annotation_range in candidates:
        try:
            compiler = _FunctionCompiler(encoded, parameters, has_vararg)
            program = compiler.compile(body)
            optimization = optimize_program_ir(program, superinstruction_level)
            validate_program_ir(program)
            code = compiler.builder.assemble(
                stored_opcodes,
                encode_operand=profile.encode_operand if profile.operand_encoding is not None else None,
            )
            validate_encoded_bytecode(code, stored_opcodes, profile)
            if profile.packed_bytecode:
                validate_packed_round_trip(code)
        except FunctionVmError:
            if forced:
                raise
            continue
        except (VmValidationError, BytecodePackingError) as exc:
            if forced:
                row, column = body.start_point
                raise FunctionVmError(
                    f"VM validation failed for forced function body at line {row + 1}, column {column + 1}: {exc}"
                ) from exc
            continue
        if total_instructions + len(code) > max_instructions:
            if forced:
                raise FunctionVmError(
                    f"Forced VM functions exceed the combined instruction limit of {max_instructions:,}."
                )
            continue
        total_instructions += len(code)
        total_ir_instructions += sum(isinstance(item, Instruction) for item in program.instructions)
        total_fused_instructions += optimization.fused_instructions
        handle = profile.new_handle(rng, used_handles)
        guard_token = rng.randint(1_000_003, 1_000_000_007)
        sentinel_positions = sorted(rng.sample(range(1, len(code) + 1), min(3, len(code))))
        sentinel_words = tuple((position, code[position - 1]) for position in sentinel_positions)
        constant_positions = sorted(rng.sample(range(1, len(program.constants) + 1), min(2, len(program.constants))))
        constant_canaries = tuple(
            (position, *_constant_canary(program.constants[position - 1])) for position in constant_positions
        )
        functions.append(
            CompiledFunction(
                handle=handle,
                guard_token=guard_token,
                sentinel_words=sentinel_words,
                constant_canaries=constant_canaries,
                code=code,
                program=program,
                parameters=parameters,
                has_vararg=has_vararg,
                body_start=body.start_byte,
                body_end=body.end_byte,
            )
        )
        if forced and annotation_range is not None:
            annotation_ranges.append(annotation_range)
        else:
            automatically_virtualized += 1

    if not functions:
        return FunctionVmResult(source, 0, None, 0, 0, 0, 0, 0, 0)

    run_name, prelude = _render_shared_runtime(
        rng,
        used_names,
        functions,
        opcodes,
        profile,
        anti_tamper_mode,
    )
    replacements: list[tuple[int, int, bytes]] = []
    for function in functions:
        arguments = "{" + ",".join(function.parameters) + "}"
        externals = "{" + ",".join(function.program.externals) + "}"
        setter_value = _random_name(rng, used_names, profile)
        setter_entries = [
            f"function({setter_value}) {external}={setter_value} end"
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", external)
            else "false"
            for external in function.program.externals
        ]
        setters = "{" + ",".join(setter_entries) + "}"
        varargs = "{...}" if function.has_vararg else "{}"
        vararg_count = 'select("#",...)' if function.has_vararg else "0"
        invocation = (
            f"{run_name}({function.handle},{function.guard_token},{arguments},"
            f"{externals},{setters},{varargs},{vararg_count})"
        )
        if function.program.returns_multiple:
            wrapper = f"return {invocation}"
        elif profile.dispatcher == "bucket":
            result_name = _random_name(rng, used_names, profile)
            wrapper = f"local {result_name}={invocation};return {result_name}"
        elif profile.dispatcher == "binary":
            wrapper = f"return ({invocation})"
        else:
            wrapper = f"return {invocation}"
        replacements.append((function.body_start, function.body_end, wrapper.encode("utf-8")))
    replacements.extend((start, end, b"") for start, end in annotation_ranges)

    for start, end, replacement in sorted(replacements, reverse=True):
        encoded = encoded[:start] + replacement + encoded[end:]
    packed_bytecode_bytes = (
        sum(len(pack_words(function.code)) for function in functions) if profile.packed_bytecode else 0
    )
    profile_name = (
        f"family:{profile.family}/execution:{profile.execution_style}/"
        f"{profile.dispatcher}/{profile.loop_style}/{profile.prelude}/"
        f"stack:{'up' if profile.stack_direction == 1 else 'down'}/"
        f"opcode:{'affine' if profile.opcode_encoding else 'raw'}/"
        f"operand:{'affine' if profile.operand_encoding else 'raw'}/"
        f"register:{'affine' if profile.register_encoding else 'raw'}/"
        f"code:{'packed' if profile.packed_bytecode else 'table'}/"
        f"bootstrap:{profile.bootstrap_shape}/decoys:{profile.decoy_opcode_count}/"
        f"integrity:{profile.integrity_family}"
    )
    return FunctionVmResult(
        prelude + encoded.decode("utf-8"),
        len(functions),
        profile_name,
        automatically_virtualized,
        total_ir_instructions,
        total_instructions,
        len(prelude.encode("utf-8")),
        packed_bytecode_bytes,
        total_fused_instructions,
    )
