from __future__ import annotations

import argparse
import hashlib
import json
import re
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from benchmarks.tamper_mutations import MutationError, _split_table
from lurith.lexer import decode_lua_string
from lurith.vm_packing import BytecodePackingError, unpack_words

_IDENTIFIER = r"[A-Za-z_][A-Za-z0-9_]*"


@dataclass(frozen=True, slots=True)
class RuntimeStructure:
    programs: str
    program: str
    index: str
    code: str
    constants: str
    instruction_pointer: str
    stack_pointer: str
    opcode: str
    locals: str | None
    stack: str | None
    reader: str | None


@dataclass(frozen=True, slots=True)
class RecoveredInstruction:
    pc: int
    raw_opcode: int
    semantic_opcode: str | None
    operands: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class StructuralAnalysis:
    source_bytes: int
    analysis_ms: float
    dispatcher: str | None
    bootstrap: str | None
    packed: bool | None
    record_fields: dict[str, int]
    record_field_count: int
    record_source: str | None
    encoded_handle: int | None
    constants: tuple[str, ...]
    code_words: tuple[int, ...]
    opcode_arities: dict[int, int]
    opcode_meanings: dict[int, str]
    instructions: tuple[RecoveredInstruction, ...]
    instruction_boundaries: tuple[int, ...]
    basic_blocks: tuple[int, ...]
    control_flow_edges: tuple[tuple[int, int], ...]
    wrapper_function_count: int
    raw_fingerprint: str
    canonical_fingerprint: str
    findings: tuple[str, ...]


def _integer(expression: str) -> int:
    value = expression.strip().replace("_", "")
    sign = -1 if value.startswith("-") else 1
    unsigned = value[1:] if value[:1] in {"-", "+"} else value
    if unsigned.lower().startswith("0x"):
        return sign * int(unsigned[2:], 16)
    if re.fullmatch(r"[0-9]+", unsigned):
        return sign * int(unsigned, 10)
    raise ValueError(f"not a direct integer literal: {expression!r}")


def _discover_runtime(source: str) -> RuntimeStructure | None:
    lookup_pattern = re.compile(
        rf"local (?P<program>{_IDENTIFIER})=(?P<programs>{_IDENTIFIER})\[(?P<index>{_IDENTIFIER})\]\n"
        rf"(?:[^\n]*\n){{0,2}}?"
        rf"local (?P<code>{_IDENTIFIER}),(?P<constants>{_IDENTIFIER})="
        rf"(?P=program)\[(?P<code_field>[1-9][0-9]*)\],"
        rf"(?P=program)\[(?P<constants_field>[1-9][0-9]*)\]"
    )
    lookup = lookup_pattern.search(source)
    if lookup is None:
        return None
    values = lookup.groupdict()
    code = values["code"]
    ip_candidates = list(
        re.finditer(
            rf"(?:local )?(?P<value>{_IDENTIFIER})={re.escape(code)}\[(?P<ip>{_IDENTIFIER})\];"
            rf"(?P=ip)=(?P=ip)\+1",
            source,
        )
    )
    if not ip_candidates:
        return None
    best = max(
        ip_candidates,
        key=lambda match: source.count(match.group("value") + "=="),
    )
    opcode = best.group("value")
    instruction_pointer = best.group("ip")
    state = re.search(
        rf"local {re.escape(instruction_pointer)},(?P<sp>{_IDENTIFIER})=1,-?[0-9]+",
        source,
    )
    if state is None:
        return None
    frame = re.search(rf"local (?P<locals>{_IDENTIFIER}), (?P<stack>{_IDENTIFIER})=\{{\}},\{{\}}", source)
    reader = None
    reader_match = re.search(
        rf"local function (?P<reader>{_IDENTIFIER})\(\)\n"
        rf"local {_IDENTIFIER}={re.escape(code)}\[{re.escape(instruction_pointer)}\];",
        source,
    )
    if reader_match is not None:
        reader = reader_match.group("reader")
    return RuntimeStructure(
        programs=values["programs"],
        program=values["program"],
        index=values["index"],
        code=code,
        constants=values["constants"],
        instruction_pointer=instruction_pointer,
        stack_pointer=state.group("sp"),
        opcode=opcode,
        locals=frame.group("locals") if frame is not None else None,
        stack=frame.group("stack") if frame is not None else None,
        reader=reader,
    )


def _record_field_map(source: str, runtime: RuntimeStructure) -> dict[str, int]:
    fields: dict[str, int] = {}
    code_lookup = re.search(
        rf"local {re.escape(runtime.code)},{re.escape(runtime.constants)}="
        rf"{re.escape(runtime.program)}\[(\d+)\],{re.escape(runtime.program)}\[(\d+)\]",
        source,
    )
    if code_lookup is not None:
        fields["code"] = int(code_lookup.group(1))
        fields["constants"] = int(code_lookup.group(2))

    bootstrap_accesses = []
    for line in source.splitlines():
        if "[2][" not in line:
            continue
        match = re.search(r"\[2\]\[(\d+)\]", line)
        if match is not None:
            bootstrap_accesses.append((line, int(match.group(1))))
    # The bootstrap hashes guard, code length, constant count, sentinel-pair count, and canary count in order.
    if len(bootstrap_accesses) >= 5:
        tail = bootstrap_accesses[:5]
        fields.setdefault("guard", tail[0][1])
        fields.setdefault("code", tail[1][1])
        fields.setdefault("constants", tail[2][1])
        fields.setdefault("sentinels", tail[3][1])
        fields.setdefault("constant_canaries", tail[4][1])

    parameter_matches = re.findall(
        rf"for {_IDENTIFIER}=1,{re.escape(runtime.program)}\[(\d+)\] do",
        source,
    )
    if parameter_matches:
        fields["parameters"] = int(parameter_matches[0])

    inequalities = re.findall(
        rf"if {_IDENTIFIER}~={re.escape(runtime.program)}\[(\d+)\] then error",
        source,
    )
    if inequalities:
        fields.setdefault("guard", int(inequalities[0]))
        if len(inequalities) > 1:
            fields["checksum"] = int(inequalities[-1])

    direct_fields = re.findall(
        rf"local {_IDENTIFIER}={re.escape(runtime.program)}\[(\d+)\]",
        source,
    )
    candidates = [int(value) for value in direct_fields if int(value) not in fields.values()]
    if "sentinels" not in fields and candidates:
        fields["sentinels"] = candidates.pop(0)
    if "constant_canaries" not in fields and candidates:
        fields["constant_canaries"] = candidates.pop(0)

    remaining = sorted(set(range(1, 9)) - set(fields.values()))
    if len(remaining) == 1 or "checksum" in fields and len(remaining) == 1:
        fields["locals"] = remaining[0]
    return fields


def _extract_record(source: str) -> tuple[str | None, int | None]:
    for line in source.splitlines():
        match = re.fullmatch(rf"local {_IDENTIFIER}=(\{{\{{.*\}}\}})", line)
        if match is None:
            continue
        try:
            entries = _split_table(match.group(1))
            if not entries:
                continue
            first = _split_table(entries[0])
            if len(first) != 2 or not first[1].startswith("{"):
                continue
            return first[1], _integer(first[0])
        except (MutationError, ValueError):
            continue
    return None, None


def _decode_record(
    record_source: str | None,
    field_map: dict[str, int],
) -> tuple[tuple[str, ...], tuple[int, ...], bool | None, list[str]]:
    findings: list[str] = []
    if record_source is None:
        return (), (), None, ["program record not recovered"]
    try:
        fields = _split_table(record_source)
    except MutationError:
        return (), (), None, ["program record parse failed"]
    constants: tuple[str, ...] = ()
    code: tuple[int, ...] = ()
    packed = None
    constants_field = field_map.get("constants")
    if constants_field is not None and constants_field <= len(fields):
        try:
            constants = tuple(_split_table(fields[constants_field - 1]))
        except MutationError:
            findings.append("constant pool parse failed")
    code_field = field_map.get("code")
    if code_field is not None and code_field <= len(fields):
        value = fields[code_field - 1]
        if value.startswith("{"):
            packed = False
            try:
                code = tuple(_integer(item) for item in _split_table(value))
            except (MutationError, ValueError):
                findings.append("numeric bytecode table parse failed")
        else:
            packed = True
            decoded = decode_lua_string(value)
            if decoded is None:
                findings.append("packed bytecode string decode failed")
            else:
                try:
                    code = tuple(unpack_words(decoded))
                except BytecodePackingError:
                    findings.append("packed bytecode varint decode failed")
    return constants, code, packed, findings


def _decode_formula(source: str, variable: str) -> tuple[int, int, int] | None:
    match = re.search(
        rf"{re.escape(variable)}=\(\(\({re.escape(variable)}\)-(\d+)\)\*(\d+)\)%([0-9]+)",
        source,
    )
    if match is None:
        return None
    return tuple(int(match.group(index)) for index in range(1, 4))


def _operand_formula(source: str, runtime: RuntimeStructure) -> tuple[int, int, int] | None:
    if runtime.reader is None:
        return None
    match = re.search(
        rf"local function {re.escape(runtime.reader)}\(\).*?return "
        rf"\(\(\(({_IDENTIFIER})\)-(\d+)\)\*(\d+)\)%([0-9]+).*?end",
        source,
        re.DOTALL,
    )
    if match is None:
        return None
    return int(match.group(2)), int(match.group(3)), int(match.group(4))


def _decoded(value: int, formula: tuple[int, int, int] | None) -> int:
    if formula is None:
        return value
    increment, inverse, modulus = formula
    return ((value - increment) * inverse) % modulus


def _handler_lines(source: str, opcode: str) -> dict[int, str]:
    pattern = re.compile(rf"(?:if|elseif) {re.escape(opcode)}==([0-9]+) then(?: (.*))?")
    handlers: dict[int, str] = {}
    for line in source.splitlines():
        match = pattern.fullmatch(line)
        if match is not None:
            handlers[int(match.group(1))] = match.group(2) or ""
    return handlers


def _handler_arity(body: str, runtime: RuntimeStructure) -> int:
    reader_count = (
        len(re.findall(rf"local {_IDENTIFIER}={re.escape(runtime.reader)}\(\)", body))
        if runtime.reader is not None
        else 0
    )
    direct_count = len(
        re.findall(
            rf"local {_IDENTIFIER}={re.escape(runtime.code)}\[{re.escape(runtime.instruction_pointer)}\];"
            rf"{re.escape(runtime.instruction_pointer)}={re.escape(runtime.instruction_pointer)}\+1",
            body,
        )
    )
    return reader_count + direct_count


def _classify_handler(body: str, runtime: RuntimeStructure, arity: int) -> str | None:
    stack = runtime.stack
    sp = runtime.stack_pointer
    locals_name = runtime.locals
    constants = runtime.constants
    ip = runtime.instruction_pointer
    if stack is None:
        return None
    stack_at_sp = rf"{re.escape(stack)}\[{re.escape(sp)}\]"
    if re.search(rf"return {stack_at_sp}(?:$|;)", body):
        return "RETURN"
    if re.search(rf"{stack_at_sp}={re.escape(constants)}\[", body):
        return "CONST"
    for name, value in (("TRUE", "true"), ("FALSE", "false"), ("NIL", "nil")):
        if re.fullmatch(
            rf"{re.escape(sp)}={re.escape(sp)}[+-]1;{stack_at_sp}={value}",
            body,
        ):
            return name
    if re.search(rf"{stack_at_sp}=-{stack_at_sp}", body):
        return "NEG"
    if re.search(rf"{stack_at_sp}=not {stack_at_sp}", body):
        return "NOT"
    if re.search(rf"{stack_at_sp}=#{stack_at_sp}", body):
        return "LEN"
    if "={} " in body or re.search(rf"{stack_at_sp}=\{{\}}", body):
        return "NEW_TABLE"
    if locals_name is not None:
        local_slot = rf"{re.escape(locals_name)}\[.+?\]"
        if arity == 3 and re.search(
            rf"{local_slot}={local_slot}\+{re.escape(constants)}\[",
            body,
        ):
            return "ADD_LOCAL_CONST_SET"
        if arity == 3 and re.search(rf"{local_slot}={local_slot}\+{local_slot}", body):
            return "ADD_LOCALS_SET"
        if arity == 3 and f"if {locals_name}[" in body and f"~={constants}[" in body:
            return "JNE_LOCAL_CONST"
        if arity == 1 and re.search(rf"{local_slot}={local_slot}\+0$", body):
            return "COERCE_NUMBER"
        if arity == 1 and re.search(rf"if {local_slot}==0 then error", body):
            return "CHECK_STEP"
        if re.search(rf"{stack_at_sp}={local_slot}", body):
            return "GET_LOCAL"
        if re.search(rf"{local_slot}={stack_at_sp}", body):
            return "SET_LOCAL"
    if re.search(rf"{stack_at_sp}=nil;{re.escape(sp)}={re.escape(sp)}[+-]1$", body):
        return "POP"
    binary = re.search(rf"{stack_at_sp}={_IDENTIFIER}(\.\.|==|~=|<=|>=|[+*/%^<>-]){_IDENTIFIER}", body)
    if binary is not None:
        symbols = {
            "+": "ADD",
            "-": "SUB",
            "*": "MUL",
            "/": "DIV",
            "%": "MOD",
            "^": "POW",
            "..": "CONCAT",
            "==": "EQ",
            "~=": "NE",
            "<": "LT",
            "<=": "LE",
            ">": "GT",
            ">=": "GE",
        }
        return symbols[binary.group(1)]
    if arity == 1 and re.search(rf";{re.escape(ip)}={_IDENTIFIER}$", body):
        return "JUMP"
    if arity == 1 and f"then {ip}=" in body:
        if "if not" in body and "=nil" in body:
            return "JFALSE_POP"
        if "if not" in body:
            return "JFALSE_KEEP"
        return "JTRUE_KEEP"
    if "then return" in body and arity == 1:
        return "RETURN_MULTI"
    return None


def _dispatcher_shape(source: str, runtime: RuntimeStructure) -> str:
    if re.search(
        rf"local {_IDENTIFIER}={_IDENTIFIER}\[{re.escape(runtime.opcode)}\]\nif {_IDENTIFIER}==1 then",
        source,
    ):
        return "bucket"
    if re.search(rf"if {re.escape(runtime.opcode)}<[0-9]+ then", source):
        return "binary"
    return "linear"


def _bootstrap_shape(source: str, programs: str) -> str | None:
    if re.search(rf"local {re.escape(programs)}, {_IDENTIFIER}=\{{\}},", source):
        return "state"
    if f"local {programs}=(function()" in source:
        return "iife"
    if re.search(rf"local {re.escape(programs)}={_IDENTIFIER}\(\);{_IDENTIFIER}=nil", source):
        return "closure"
    if f"local {programs};do" in source:
        return "direct"
    return None


def _wrapper_count(source: str) -> int:
    pattern = re.compile(
        rf"\b{_IDENTIFIER}\([^,\n]+,[^,\n]+,\{{[^{{}}\n]*\}},\{{[^{{}}\n]*\}},"
        rf"\{{[^{{}}\n]*\}},\{{[^{{}}\n]*\}},"
    )
    return len(pattern.findall(source))


def _decode_instructions(
    code: tuple[int, ...],
    handlers: dict[int, str],
    runtime: RuntimeStructure,
    opcode_formula: tuple[int, int, int] | None,
    operand_formula: tuple[int, int, int] | None,
) -> tuple[list[RecoveredInstruction], dict[int, int], dict[int, str], list[str]]:
    arities = {opcode: _handler_arity(body, runtime) for opcode, body in handlers.items()}
    meanings = {
        opcode: meaning
        for opcode, body in handlers.items()
        if (meaning := _classify_handler(body, runtime, arities[opcode])) is not None
    }
    instructions = []
    findings = []
    index = 0
    while index < len(code):
        pc = index + 1
        raw_opcode = _decoded(code[index], opcode_formula)
        arity = arities.get(raw_opcode)
        if arity is None:
            findings.append(f"unknown opcode at word {pc}")
            break
        end = index + 1 + arity
        if end > len(code):
            findings.append(f"truncated recovered instruction at word {pc}")
            break
        operands = tuple(_decoded(value, operand_formula) for value in code[index + 1 : end])
        instructions.append(RecoveredInstruction(pc, raw_opcode, meanings.get(raw_opcode), operands))
        index = end
    return instructions, arities, meanings, findings


def _control_flow(instructions: list[RecoveredInstruction]) -> tuple[tuple[int, ...], tuple[tuple[int, int], ...]]:
    if not instructions:
        return (), ()
    pcs = [instruction.pc for instruction in instructions]
    next_pc = {pc: pcs[index + 1] for index, pc in enumerate(pcs[:-1])}
    blocks = {pcs[0]}
    edges: set[tuple[int, int]] = set()
    conditional = {"JFALSE_POP", "JFALSE_KEEP", "JTRUE_KEEP", "JNE_LOCAL_CONST", "GENERIC_NEXT"}
    unconditional = {"JUMP"}
    terminal = {"RETURN", "RETURN_MULTI", "RETURN_VARARG", "TAIL_CALL", "TAIL_CALL_VARARG"}
    for instruction in instructions:
        name = instruction.semantic_opcode
        following = next_pc.get(instruction.pc)
        target = None
        if name in {"JUMP", "JFALSE_POP", "JFALSE_KEEP", "JTRUE_KEEP"} and instruction.operands:
            target = instruction.operands[0]
        elif name == "JNE_LOCAL_CONST" and len(instruction.operands) >= 3:
            target = instruction.operands[2]
        elif name == "GENERIC_NEXT" and instruction.operands:
            target = instruction.operands[-1]
        if target is not None:
            blocks.add(target)
            edges.add((instruction.pc, target))
        if following is not None and name not in terminal | unconditional:
            edges.add((instruction.pc, following))
        if following is not None and name in conditional | unconditional:
            blocks.add(following)
    return tuple(sorted(blocks)), tuple(sorted(edges))


def analyze_structure(source: str) -> StructuralAnalysis:
    started = time.perf_counter_ns()
    findings: list[str] = []
    runtime = _discover_runtime(source)
    if runtime is None:
        elapsed = (time.perf_counter_ns() - started) / 1_000_000
        empty_hash = hashlib.sha256(b"unrecovered").hexdigest()
        return StructuralAnalysis(
            len(source.encode("utf-8")),
            elapsed,
            None,
            None,
            None,
            {},
            0,
            None,
            None,
            (),
            (),
            {},
            {},
            (),
            (),
            (),
            (),
            0,
            empty_hash,
            empty_hash,
            ("runtime structure not recovered",),
        )
    record_fields = _record_field_map(source, runtime)
    record_source, encoded_handle = _extract_record(source)
    constants, code, packed, record_findings = _decode_record(record_source, record_fields)
    findings.extend(record_findings)
    handlers = _handler_lines(source, runtime.opcode)
    opcode_formula = _decode_formula(source, runtime.opcode)
    operand_formula = _operand_formula(source, runtime)
    instructions, arities, meanings, decode_findings = _decode_instructions(
        code,
        handlers,
        runtime,
        opcode_formula,
        operand_formula,
    )
    findings.extend(decode_findings)
    blocks, edges = _control_flow(instructions)
    dispatcher = _dispatcher_shape(source, runtime)
    bootstrap = _bootstrap_shape(source, runtime.programs)
    wrapper_count = _wrapper_count(source)
    raw_material = {
        "dispatcher": dispatcher,
        "bootstrap": bootstrap,
        "packed": packed,
        "record_fields": record_fields,
        "opcodes": sorted(handlers),
        "source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
    }
    canonical_material = {
        "instructions": [
            instruction.semantic_opcode or f"arity:{arities.get(instruction.raw_opcode)}"
            for instruction in instructions
        ],
        "constants": list(constants),
        "blocks": list(blocks),
        "edges": [list(edge) for edge in edges],
        "functions": wrapper_count,
    }
    raw_fingerprint = hashlib.sha256(json.dumps(raw_material, sort_keys=True).encode()).hexdigest()
    canonical_fingerprint = hashlib.sha256(json.dumps(canonical_material, sort_keys=True).encode()).hexdigest()
    elapsed = (time.perf_counter_ns() - started) / 1_000_000
    return StructuralAnalysis(
        source_bytes=len(source.encode("utf-8")),
        analysis_ms=elapsed,
        dispatcher=dispatcher,
        bootstrap=bootstrap,
        packed=packed,
        record_fields=record_fields,
        record_field_count=len(record_fields),
        record_source=record_source,
        encoded_handle=encoded_handle,
        constants=constants,
        code_words=code,
        opcode_arities=arities,
        opcode_meanings=meanings,
        instructions=tuple(instructions),
        instruction_boundaries=tuple(instruction.pc for instruction in instructions),
        basic_blocks=blocks,
        control_flow_edges=edges,
        wrapper_function_count=wrapper_count,
        raw_fingerprint=raw_fingerprint,
        canonical_fingerprint=canonical_fingerprint,
        findings=tuple(findings),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Recover and normalize Lurith function-VM structure.")
    parser.add_argument("file", type=Path)
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    args = parser.parse_args()
    report = analyze_structure(args.file.read_text(encoding="utf-8"))
    if args.json:
        print(json.dumps(asdict(report), indent=2, sort_keys=True))
    else:
        print(f"dispatcher: {report.dispatcher or 'unrecovered'}")
        print(f"bootstrap: {report.bootstrap or 'unrecovered'}")
        print(f"packed: {report.packed}")
        print(f"record fields: {report.record_field_count}/8")
        print(f"constants: {len(report.constants)}")
        print(f"code words: {len(report.code_words)}")
        print(f"instruction boundaries: {len(report.instruction_boundaries)}")
        print(f"opcode meanings: {len(report.opcode_meanings)}/{len(report.opcode_arities)}")
        print(f"basic blocks: {len(report.basic_blocks)}")
        print(f"control-flow edges: {len(report.control_flow_edges)}")
        print(f"wrapper functions: {report.wrapper_function_count}")
        print(f"analysis: {report.analysis_ms:.3f} ms")
        for finding in report.findings:
            print(f"finding: {finding}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
