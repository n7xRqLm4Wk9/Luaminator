from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from lurith.vm_packing import lua_binary_literal, pack_words
from lurith.vm_validate import validate_encoded_bytecode

from .tamper_capture import CapturedVm, runtime_names


class MutationError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class MutationApplication:
    source: str
    target: str
    expected_detector: str | None
    detail: str


@dataclass(frozen=True, slots=True)
class MutationSpec:
    mutation_id: str
    category: str
    protected_property: str
    harmful: bool
    apply: Callable[[CapturedVm], MutationApplication | None]


def _replace_once(source: str, old: str, new: str) -> str:
    count = source.count(old)
    if count != 1:
        raise MutationError(f"expected one exact target, found {count}: {old[:120]!r}")
    if old == new:
        raise MutationError("mutation did not change its target")
    return source.replace(old, new, 1)


def _split_table(source: str) -> list[str]:
    if len(source) < 2 or source[0] != "{" or source[-1] != "}":
        raise MutationError(f"expected Lua table constructor, got {source[:80]!r}")
    content = source[1:-1]
    if not content:
        return []
    fields: list[str] = []
    start = 0
    curly = square = round_depth = 0
    quote: str | None = None
    escape = False
    long_close: str | None = None
    index = 0
    while index < len(content):
        character = content[index]
        if long_close is not None:
            if content.startswith(long_close, index):
                index += len(long_close)
                long_close = None
                continue
            index += 1
            continue
        if quote is not None:
            if escape:
                escape = False
            elif character == "\\":
                escape = True
            elif character == quote:
                quote = None
            index += 1
            continue
        if character in {'"', "'"}:
            quote = character
            index += 1
            continue
        if character == "[":
            long_match = re.match(r"\[(=*)\[", content[index:])
            if long_match is not None:
                long_close = "]" + long_match.group(1) + "]"
                index += len(long_match.group(0))
                continue
            square += 1
        elif character == "]":
            square -= 1
        elif character == "{":
            curly += 1
        elif character == "}":
            curly -= 1
        elif character == "(":
            round_depth += 1
        elif character == ")":
            round_depth -= 1
        elif character == "," and curly == square == round_depth == 0:
            fields.append(content[start:index])
            start = index + 1
        if min(curly, square, round_depth) < 0:
            raise MutationError("unbalanced Lua expression while splitting table")
        index += 1
    if quote is not None or long_close is not None or curly or square or round_depth:
        raise MutationError("unterminated Lua expression while splitting table")
    fields.append(content[start:])
    return fields


def _join_table(fields: list[str]) -> str:
    return "{" + ",".join(fields) + "}"


def _plus_one(expression: str) -> str:
    return f"(({expression})+1)"


def _record_fields(capture: CapturedVm) -> list[str]:
    fields = _split_table(capture.record_source)
    if len(fields) != len(capture.require_profile().record_order):
        raise MutationError("captured program record does not match its profile layout")
    return fields


def _mutate_record_field(
    capture: CapturedVm,
    field: str,
    transform: Callable[[str], str],
    *,
    detector: str | None,
    detail: str,
) -> MutationApplication:
    profile = capture.require_profile()
    fields = _record_fields(capture)
    field_index = profile.record_index(field) - 1
    fields[field_index] = transform(fields[field_index])
    changed_record = _join_table(fields)
    mutated = _replace_once(capture.source, capture.record_source, changed_record)
    return MutationApplication(mutated, f"program-record.{field}", detector, detail)


def _runtime_integrity_detector(capture: CapturedVm, mechanism: str) -> str | None:
    return None if capture.anti_tamper_mode == "off" else mechanism


def _full_integrity_detector(capture: CapturedVm) -> str | None:
    return _runtime_integrity_detector(capture, "full program checksum")


def _post_verification_detector(capture: CapturedVm, call_number: int = 3) -> str | None:
    profile = capture.require_profile()
    mode = capture.anti_tamper_mode
    if mode == "always":
        return "full program checksum"
    if mode == "sampled" and call_number % profile.integrity_sample_period == profile.integrity_sample_slot:
        return "sampled full program checksum"
    return None


def _mutate_assignment_table_line(line: str, field_index: int, transform: Callable[[str], str]) -> str:
    match = re.fullmatch(r"(local [A-Za-z_][A-Za-z0-9_]*=)(\{.*\})", line)
    if match is None:
        raise MutationError(f"unable to parse bootstrap table assignment: {line[:120]!r}")
    fields = _split_table(match.group(2))
    if not 0 <= field_index < len(fields):
        raise MutationError("bootstrap table field index is out of range")
    fields[field_index] = transform(fields[field_index])
    return match.group(1) + _join_table(fields)


def benign_noop(capture: CapturedVm) -> MutationApplication:
    insertion = "do local __lurith_tamper_noop=0 end\n"
    return MutationApplication(insertion + capture.source, "top-level benign statement", None, "semantic no-op")


def benign_numeric_representation(capture: CapturedVm) -> MutationApplication:
    profile = capture.require_profile()
    fields = _record_fields(capture)
    constants_index = profile.record_index("constants") - 1
    constants = _split_table(fields[constants_index])
    selected = None
    replacement = None
    for index, literal in enumerate(constants):
        stripped = literal.replace("_", "")
        protected = re.fullmatch(r'tonumber\("([0-9]+)"\)', stripped)
        if protected is not None:
            value = int(protected.group(1), 10)
            selected = index
            replacement = f'tonumber("0x{value:X}")'
            break
        if re.fullmatch(r"[0-9]+", stripped):
            value = int(stripped, 10)
            selected = index
            replacement = f"0x{value:X}"
            if replacement != literal:
                break
    if selected is None or replacement is None:
        raise MutationError("no decimal integer constant is available for a lexical-equivalence control")
    original = constants[selected]
    constants[selected] = replacement
    fields[constants_index] = _join_table(constants)
    changed_record = _join_table(fields)
    mutated = _replace_once(capture.source, capture.record_source, changed_record)
    return MutationApplication(
        mutated,
        f"constant-pool[{selected + 1}] lexical form",
        None,
        f"equivalent numeric representation {original!r} -> {replacement!r}",
    )


def bootstrap_canary(capture: CapturedVm) -> MutationApplication:
    line = capture.bootstrap_lines[1]
    changed = _mutate_assignment_table_line(line, 0, _plus_one)
    return MutationApplication(
        _replace_once(capture.source, line, changed),
        "bootstrap.canaries[1]",
        "bootstrap manifest",
        "changed one bootstrap canary without updating the expected manifest",
    )


def manifest_opcode_value(capture: CapturedVm) -> MutationApplication:
    line = capture.bootstrap_lines[2]
    changed = _mutate_assignment_table_line(line, 0, _plus_one)
    return MutationApplication(
        _replace_once(capture.source, line, changed),
        "bootstrap.opcode-manifest[1]",
        "bootstrap manifest",
        "changed one manifest opcode value",
    )


def manifest_expected_value(capture: CapturedVm) -> MutationApplication:
    candidates = [line for line in capture.bootstrap_lines if "~=" in line and " then error(" in line]
    if len(candidates) != 1:
        raise MutationError(f"expected one bootstrap manifest comparison, found {len(candidates)}")
    line = candidates[0]
    match = re.fullmatch(r"(if [A-Za-z_][A-Za-z0-9_]*~=)(.+)( then error\(.+)", line)
    if match is None:
        raise MutationError("unable to parse bootstrap manifest comparison")
    changed = match.group(1) + _plus_one(match.group(2)) + match.group(3)
    return MutationApplication(
        _replace_once(capture.source, line, changed),
        "bootstrap.expected-manifest",
        "bootstrap manifest",
        "changed the expected manifest checksum",
    )


def bootstrap_encoded_handle(capture: CapturedVm) -> MutationApplication:
    line = capture.bootstrap_lines[0]
    match = re.fullmatch(r"(local [A-Za-z_][A-Za-z0-9_]*=)(\{.*\})", line)
    if match is None:
        raise MutationError("unable to parse bootstrap data table")
    entries = _split_table(match.group(2))
    if not entries:
        raise MutationError("bootstrap data has no entries")
    entry = _split_table(entries[0])
    if len(entry) != 2:
        raise MutationError("bootstrap data entry has an unexpected shape")
    entry[0] = _plus_one(entry[0])
    entries[0] = _join_table(entry)
    changed = match.group(1) + _join_table(entries)
    return MutationApplication(
        _replace_once(capture.source, line, changed),
        "bootstrap.encoded-handle",
        "bootstrap manifest",
        "changed the encoded program handle before reconstruction",
    )


def _mutate_wrapper_argument(capture: CapturedVm, argument: int) -> MutationApplication:
    run_name = capture.run_name
    if run_name is None:
        raise MutationError("run function name was not captured")
    pattern = re.compile(rf"\b{re.escape(run_name)}\((?P<handle>[^,\r\n]+),(?P<guard>[^,\r\n]+),\{{")
    matches = list(pattern.finditer(capture.source))
    if len(matches) != 1:
        raise MutationError(f"expected one VM wrapper invocation, found {len(matches)}")
    group = "handle" if argument == 0 else "guard"
    start, end = matches[0].span(group)
    original = capture.source[start:end]
    mutated = capture.source[:start] + _plus_one(original) + capture.source[end:]
    if argument == 0:
        names = runtime_names(capture)
        semantic_error = capture.require_profile().error_tokens[3]
        handle_check = f'if {names.program}==nil then error("{semantic_error}",0) end'
        detector = "function identity/handle presence" if handle_check in capture.source else None
        return MutationApplication(
            mutated,
            "wrapper.handle",
            detector,
            "changed the wrapper lookup handle",
        )
    return MutationApplication(
        mutated,
        "wrapper.guard-token",
        _runtime_integrity_detector(capture, "wrapper/program guard binding"),
        "changed only the wrapper-supplied guard token",
    )


def wrapper_handle(capture: CapturedVm) -> MutationApplication:
    return _mutate_wrapper_argument(capture, 0)


def wrapper_guard(capture: CapturedVm) -> MutationApplication:
    return _mutate_wrapper_argument(capture, 1)


def program_guard(capture: CapturedVm) -> MutationApplication:
    return _mutate_record_field(
        capture,
        "guard",
        _plus_one,
        detector="bootstrap manifest",
        detail="changed the program-record guard covered by bootstrap validation",
    )


def sentinel_expected_word(capture: CapturedVm) -> MutationApplication:
    def transform(table: str) -> str:
        fields = _split_table(table)
        if len(fields) < 2:
            raise MutationError("program has no sentinel pair")
        fields[1] = _plus_one(fields[1])
        return _join_table(fields)

    return _mutate_record_field(
        capture,
        "sentinels",
        transform,
        detector=_runtime_integrity_detector(capture, "decoded-code sentinel"),
        detail="changed a sentinel's expected word while leaving code unchanged",
    )


def constant_canary_expected(capture: CapturedVm) -> MutationApplication:
    def transform(table: str) -> str:
        fields = _split_table(table)
        if len(fields) < 3:
            raise MutationError("program has no constant canary")
        fields[2] = _plus_one(fields[2])
        return _join_table(fields)

    return _mutate_record_field(
        capture,
        "constant_canaries",
        transform,
        detector=_runtime_integrity_detector(capture, "constant-pool canary"),
        detail="changed a constant canary's expected hash",
    )


def _changed_constant(literal: str, marker: str) -> str:
    if literal.startswith(('"', "'", "[")):
        return f'"{marker}"'
    return _plus_one(literal)


def selected_constant_pool_value(capture: CapturedVm) -> MutationApplication:
    function = capture.function
    if not function.constant_canaries:
        raise MutationError("program has no selected constant canary")
    selected_index = function.constant_canaries[0][0]

    def transform(table: str) -> str:
        constants = _split_table(table)
        if not 1 <= selected_index <= len(constants):
            raise MutationError("selected constant index is out of range")
        constants[selected_index - 1] = _changed_constant(constants[selected_index - 1], "tamper-selected-tamper")
        return _join_table(constants)

    return _mutate_record_field(
        capture,
        "constants",
        transform,
        detector=_runtime_integrity_detector(capture, "constant-pool canary"),
        detail=f"changed selected constant-pool entry {selected_index}",
    )


def table_bytecode_word(capture: CapturedVm) -> MutationApplication | None:
    profile = capture.require_profile()
    if profile.packed_bytecode:
        return None
    position = capture.function.sentinel_words[0][0]

    def transform(table: str) -> str:
        words = _split_table(table)
        if not 1 <= position <= len(words):
            raise MutationError("sentinel bytecode position is out of range")
        words[position - 1] = _plus_one(words[position - 1])
        return _join_table(words)

    return _mutate_record_field(
        capture,
        "code",
        transform,
        detector=_runtime_integrity_detector(capture, "decoded-code sentinel"),
        detail=f"changed table bytecode at sentinel word {position}",
    )


def packed_bytecode_word(capture: CapturedVm) -> MutationApplication | None:
    profile = capture.require_profile()
    if not profile.packed_bytecode:
        return None
    function = capture.function
    original_length = len(pack_words(function.code))
    position = None
    changed_code = None
    for candidate, _ in function.sentinel_words:
        words = list(function.code)
        words[candidate - 1] += 1
        if len(pack_words(words)) == original_length:
            position = candidate
            changed_code = words
            break
    if position is None or changed_code is None:
        raise MutationError("no sentinel word can be changed without changing packed byte length")
    changed_literal = lua_binary_literal(pack_words(changed_code))
    return _mutate_record_field(
        capture,
        "code",
        lambda _table: changed_literal,
        detector=_runtime_integrity_detector(capture, "decoded-code sentinel"),
        detail=f"changed packed bytecode at sentinel word {position} without changing blob length",
    )


def dispatch_opcode_mapping(capture: CapturedVm) -> MutationApplication:
    names = runtime_names(capture)
    reverse = {value: name for name, value in capture.stored_opcodes.items()}
    instruction = reverse.get(capture.function.code[0])
    if instruction is None:
        raise MutationError("first encoded opcode has no mapping")
    raw_opcode = capture.opcodes[instruction]
    used = set(capture.manifest_opcodes.values())
    replacement = next((value for value in range(3, 997) if value not in used), None)
    if replacement is None:
        raise MutationError("no unused dispatcher opcode is available")
    old = f"{names.opcode}=={raw_opcode} then"
    new = f"{names.opcode}=={replacement} then"
    return MutationApplication(
        _replace_once(capture.source, old, new),
        f"dispatcher.mapping.{instruction}",
        "dispatcher invalid-opcode rejection",
        f"removed the live {instruction} opcode mapping from its handler",
    )


def instruction_pointer_start(capture: CapturedVm) -> MutationApplication:
    names = runtime_names(capture)
    profile = capture.require_profile()
    old = f"local {names.instruction_pointer},{names.stack_pointer}=1,{profile.stack_origin}"
    new = f"local {names.instruction_pointer},{names.stack_pointer}=2,{profile.stack_origin}"
    mutated = _replace_once(capture.source, old, new)
    semantic_error = capture.require_profile().error_tokens[3]
    state_check = f'if {names.instruction_pointer}~=1 then error("{semantic_error}",0) end'
    detector = "control-flow entry state" if state_check in capture.source else None
    return MutationApplication(
        mutated,
        "runtime.instruction-pointer-initial-state",
        detector,
        "started execution on bytecode word 2 instead of instruction boundary 1",
    )


def stack_transition(capture: CapturedVm) -> MutationApplication:
    names = runtime_names(capture)
    profile = capture.require_profile()
    raw_opcode = capture.opcodes["CONST"]
    condition = f"{names.opcode}=={raw_opcode} then"
    candidates = [line for line in capture.source.splitlines() if condition in line]
    if len(candidates) != 1:
        raise MutationError(f"expected one CONST handler, found {len(candidates)}")
    line = candidates[0]
    old_step = f"{names.stack_pointer}={names.stack_pointer}{'+1' if profile.stack_direction == 1 else '-1'};"
    new_step = f"{names.stack_pointer}={names.stack_pointer}{'+2' if profile.stack_direction == 1 else '-2'};"
    if line.count(old_step) != 1:
        raise MutationError("CONST handler does not contain one expected stack transition")
    changed = line.replace(old_step, new_step, 1)
    semantic_token = capture.require_profile().error_tokens[3]
    expected_step = re.escape("+1" if profile.stack_direction == 1 else "-1")
    transition_check = re.compile(
        rf"if {re.escape(names.stack_pointer)}~=[A-Za-z_][A-Za-z0-9_]*{expected_step} "
        rf'then error\("{re.escape(semantic_token)}",0\) end'
    )
    detector = "constant-load stack transition" if transition_check.search(line) else None
    return MutationApplication(
        _replace_once(capture.source, line, changed),
        "runtime.CONST stack-pointer transition",
        detector,
        "changed one legitimate stack transition from one slot to two slots",
    )


def checksum_field(capture: CapturedVm) -> MutationApplication:
    return _mutate_record_field(
        capture,
        "checksum",
        _plus_one,
        detector=_full_integrity_detector(capture),
        detail="changed the stored full-program checksum",
    )


def local_count_metadata(capture: CapturedVm) -> MutationApplication:
    return _mutate_record_field(
        capture,
        "locals",
        _plus_one,
        detector=_full_integrity_detector(capture),
        detail="changed local-frame count metadata not used by execution",
    )


def parameter_count_metadata(capture: CapturedVm) -> MutationApplication:
    return _mutate_record_field(
        capture,
        "parameters",
        _plus_one,
        detector=_full_integrity_detector(capture),
        detail="changed parameter-count metadata",
    )


def _inject_after_code_load(capture: CapturedVm, statement: str) -> str:
    names = runtime_names(capture)
    profile = capture.require_profile()
    if profile.packed_bytecode:
        if names.decoder is None:
            raise MutationError("packed profile has no captured decoder")
        anchor = (
            f"{names.code}={names.decoder}({names.code});"
            f"{names.program}[{profile.record_index('code')}]={names.code}\nend"
        )
    else:
        anchor = (
            f"local {names.code},{names.constants}={names.program}[{profile.record_index('code')}],"
            f"{names.program}[{profile.record_index('constants')}]"
        )
    return _replace_once(capture.source, anchor, anchor + "\n" + statement)


def _third_call_statement(capture: CapturedVm, mutation: str) -> str:
    program = runtime_names(capture).program
    counter = '"__lurith_tamper_calls"'
    return f"{program}[{counter}]=({program}[{counter}] or 0)+1;if {program}[{counter}]==3 then {mutation} end"


def uncanaried_constant_after_verification(capture: CapturedVm) -> MutationApplication:
    function = capture.function
    names = runtime_names(capture)
    selected = {entry[0] for entry in function.constant_canaries}
    candidates = [index for index in range(1, len(function.program.constants) + 1) if index not in selected]
    string_candidates = [
        index for index in candidates if function.program.constants[index - 1].startswith(('"', "'", "["))
    ]
    if string_candidates:
        index = string_candidates[0]
        replacement = '"tamper-post-verify"'
    elif candidates:
        index = candidates[0]
        replacement = _plus_one(names.constants + f"[{index}]")
    else:
        raise MutationError("all constant-pool entries are canary-selected")
    mutation = f"{names.constants}[{index}]={replacement}"
    statement = _third_call_statement(capture, mutation)
    return MutationApplication(
        _inject_after_code_load(capture, statement),
        f"runtime.constant-pool[{index}] after first verification",
        _post_verification_detector(capture),
        f"mutated an uncanaried constant on call 3; integrity mode is {capture.anti_tamper_mode}",
    )


def decoded_cache_after_verification(capture: CapturedVm) -> MutationApplication | None:
    profile = capture.require_profile()
    if not profile.packed_bytecode:
        return None
    function = capture.function
    decoded = validate_encoded_bytecode(function.code, capture.stored_opcodes, profile)
    sentinels = {position for position, _ in function.sentinel_words}
    string_indices = [
        index for index, literal in enumerate(function.program.constants, 1) if literal.startswith(('"', "'", "["))
    ]
    target_position = replacement_index = None
    for instruction in decoded:
        if instruction.opcode != "CONST" or not instruction.operands:
            continue
        operand_position = instruction.pc + 1
        original_index = instruction.operands[0]
        alternatives = [index for index in string_indices if index != original_index]
        if operand_position not in sentinels and alternatives:
            target_position = operand_position
            replacement_index = alternatives[0]
            break
    if target_position is None or replacement_index is None:
        raise MutationError("no non-sentinel string CONST operand is available for cache mutation")
    names = runtime_names(capture)
    stored_replacement = profile.encode_operand(replacement_index)
    mutation = f"{names.code}[{target_position}]={stored_replacement}"
    statement = _third_call_statement(capture, mutation)
    return MutationApplication(
        _inject_after_code_load(capture, statement),
        f"runtime.decoded-code-cache[{target_position}] after first verification",
        _post_verification_detector(capture),
        f"retargeted a non-sentinel CONST operand on call 3 to constant {replacement_index}",
    )


def vm_parameter_state(capture: CapturedVm) -> MutationApplication:
    names = runtime_names(capture)
    profile = capture.require_profile()
    parameter_field = profile.record_index("parameters")
    pattern = re.compile(
        rf"for [A-Za-z_][A-Za-z0-9_]*=1,{re.escape(names.program)}\[{parameter_field}\] do "
        rf"{re.escape(names.locals)}\[[^\n]+?\]=[^\n]+? end"
    )
    matches = list(pattern.finditer(capture.source))
    if len(matches) != 1:
        raise MutationError(f"expected one parameter initialization loop, found {len(matches)}")
    anchor = matches[0].group(0)
    key = profile.register_lua("1")
    injection = f"{names.locals}[{key}]=({names.locals}[{key}] or 0)+1"
    consistency_pattern = re.compile(
        rf"for [A-Za-z_][A-Za-z0-9_]*=1,{re.escape(names.program)}\[{parameter_field}\] do\n"
        rf"local [A-Za-z_][A-Za-z0-9_]*={re.escape(names.locals)}\["
    )
    detector = "parameter frame consistency" if consistency_pattern.search(capture.source) else None
    return MutationApplication(
        _replace_once(capture.source, anchor, anchor + "\n" + injection),
        "runtime.local-register parameter state",
        detector,
        "changed VM local-register state after all integrity checks",
    )


MUTATIONS = (
    MutationSpec("benign-noop", "benign-control", "false-positive control", False, benign_noop),
    MutationSpec(
        "benign-numeric-representation",
        "benign-control",
        "canonical numeric equivalence",
        False,
        benign_numeric_representation,
    ),
    MutationSpec("bootstrap-canary", "bootstrap-data", "bootstrap canaries", True, bootstrap_canary),
    MutationSpec(
        "manifest-opcode-value",
        "manifest-values",
        "opcode manifest material",
        True,
        manifest_opcode_value,
    ),
    MutationSpec(
        "manifest-expected-value",
        "manifest-values",
        "expected bootstrap checksum",
        True,
        manifest_expected_value,
    ),
    MutationSpec(
        "bootstrap-encoded-handle",
        "handles",
        "encoded bootstrap handle",
        True,
        bootstrap_encoded_handle,
    ),
    MutationSpec("wrapper-handle", "handles", "runtime program lookup handle", True, wrapper_handle),
    MutationSpec("wrapper-guard", "guard-tokens", "wrapper/program guard binding", True, wrapper_guard),
    MutationSpec("program-guard", "guard-tokens", "program-record guard", True, program_guard),
    MutationSpec("sentinel-expected", "sentinels", "decoded-code sentinel", True, sentinel_expected_word),
    MutationSpec(
        "constant-canary-expected",
        "constant-canaries",
        "constant canary expected hash",
        True,
        constant_canary_expected,
    ),
    MutationSpec(
        "selected-constant-pool-value",
        "constant-canaries",
        "canary-selected constant value",
        True,
        selected_constant_pool_value,
    ),
    MutationSpec(
        "table-bytecode-word",
        "bytecode",
        "unpacked bytecode at a sentinel",
        True,
        table_bytecode_word,
    ),
    MutationSpec(
        "packed-bytecode-word",
        "packed-bytecode",
        "packed bytecode at a decoded sentinel",
        True,
        packed_bytecode_word,
    ),
    MutationSpec(
        "dispatch-opcode-mapping",
        "opcode-mappings",
        "opcode-to-handler mapping",
        True,
        dispatch_opcode_mapping,
    ),
    MutationSpec(
        "instruction-pointer-start",
        "dispatcher-state",
        "initial control-flow state",
        True,
        instruction_pointer_start,
    ),
    MutationSpec("checksum-field", "integrity-data", "stored full checksum", True, checksum_field),
    MutationSpec(
        "decoded-cache-after-verification",
        "decoded-cache",
        "cached decoded instruction operand",
        True,
        decoded_cache_after_verification,
    ),
    MutationSpec(
        "uncanaried-constant-after-verification",
        "decoded-cache",
        "uncanaried runtime constant after verification",
        True,
        uncanaried_constant_after_verification,
    ),
    MutationSpec("vm-parameter-state", "vm-state", "VM local-register state", True, vm_parameter_state),
    MutationSpec(
        "vm-stack-transition",
        "vm-state",
        "VM stack-pointer transition",
        True,
        stack_transition,
    ),
    MutationSpec(
        "local-count-metadata",
        "generated-metadata",
        "program local-count metadata",
        True,
        local_count_metadata,
    ),
    MutationSpec(
        "parameter-count-metadata",
        "generated-metadata",
        "program parameter-count metadata",
        True,
        parameter_count_metadata,
    ),
)
