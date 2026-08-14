from __future__ import annotations

import unittest

from lurith.ir import Instruction, IRBuilder
from lurith.vm_optimize import optimize_program_ir
from lurith.vm_validate import validate_program_ir


class VmOptimizeTests(unittest.TestCase):
    def test_local_constant_addition_fuses(self) -> None:
        builder = IRBuilder()
        builder.program.local_count = 2
        constant = builder.constant("7")
        builder.emit("GET_LOCAL", 1)
        builder.emit("CONST", constant)
        builder.emit("ADD")
        builder.emit("SET_LOCAL", 2)
        builder.emit("GET_LOCAL", 2)
        builder.emit("RETURN")
        result = optimize_program_ir(builder.program, 1)
        self.assertEqual(1, result.fused_instructions)
        first = builder.program.instructions[0]
        self.assertEqual(Instruction("ADD_LOCAL_CONST_SET", (1, 1, 2)), first)
        validate_program_ir(builder.program)

    def test_local_local_addition_and_compare_jump_fuse_at_level_two(self) -> None:
        builder = IRBuilder()
        builder.program.local_count = 3
        constant = builder.constant("10")
        end = builder.new_label()
        builder.emit("GET_LOCAL", 1)
        builder.emit("GET_LOCAL", 2)
        builder.emit("ADD")
        builder.emit("SET_LOCAL", 3)
        builder.emit("GET_LOCAL", 3)
        builder.emit("CONST", constant)
        builder.emit("EQ")
        builder.emit("JFALSE_POP", end)
        builder.emit("NIL")
        builder.emit("RETURN")
        builder.mark(end)
        builder.emit("GET_LOCAL", 3)
        builder.emit("RETURN")
        result = optimize_program_ir(builder.program, 2)
        self.assertEqual(2, result.fused_instructions)
        opcodes = [item.opcode for item in builder.program.instructions if isinstance(item, Instruction)]
        self.assertIn("ADD_LOCALS_SET", opcodes)
        self.assertIn("JNE_LOCAL_CONST", opcodes)
        validate_program_ir(builder.program)

    def test_label_boundary_prevents_unsafe_fusion(self) -> None:
        builder = IRBuilder()
        builder.program.local_count = 1
        constant = builder.constant("1")
        boundary = builder.new_label()
        builder.emit("GET_LOCAL", 1)
        builder.mark(boundary)
        builder.emit("CONST", constant)
        builder.emit("ADD")
        builder.emit("SET_LOCAL", 1)
        builder.emit("GET_LOCAL", 1)
        builder.emit("RETURN")
        result = optimize_program_ir(builder.program, 2)
        self.assertEqual(0, result.fused_instructions)


if __name__ == "__main__":
    unittest.main()
