from __future__ import annotations

import random
import unittest

from lurith.ir import IRBuilder
from lurith.vm_profile import create_vm_profile
from lurith.vm_validate import VmValidationError, validate_encoded_bytecode, validate_program_ir


class VmValidationTests(unittest.TestCase):
    def test_valid_local_program_passes(self) -> None:
        builder = IRBuilder()
        builder.program.local_count = 1
        constant = builder.constant("7")
        builder.emit("CONST", constant)
        builder.emit("SET_LOCAL", 1)
        builder.emit("GET_LOCAL", 1)
        builder.emit("RETURN")
        validate_program_ir(builder.program)

    def test_stack_underflow_is_rejected(self) -> None:
        builder = IRBuilder()
        builder.emit("POP")
        builder.emit("NIL")
        builder.emit("RETURN")
        with self.assertRaisesRegex(VmValidationError, "stack underflow"):
            validate_program_ir(builder.program)

    def test_conflicting_join_depth_is_rejected(self) -> None:
        builder = IRBuilder()
        alternate = builder.new_label()
        join = builder.new_label()
        builder.emit("TRUE")
        builder.emit("JFALSE_KEEP", alternate)
        builder.emit("POP")
        builder.emit("JUMP", join)
        builder.mark(alternate)
        builder.mark(join)
        builder.emit("RETURN")
        with self.assertRaisesRegex(VmValidationError, "conflicting stack depths"):
            validate_program_ir(builder.program)

    def test_invalid_constant_index_is_rejected(self) -> None:
        builder = IRBuilder()
        builder.emit("CONST", 1)
        builder.emit("RETURN")
        with self.assertRaisesRegex(VmValidationError, "constant index"):
            validate_program_ir(builder.program)

    def test_encoded_bytecode_rejects_truncation_and_bad_targets(self) -> None:
        profile = create_vm_profile(random.Random(1), 0)
        with self.assertRaisesRegex(VmValidationError, "truncated"):
            validate_encoded_bytecode([10], {"CONST": 10, "RETURN": 20}, profile)
        with self.assertRaisesRegex(VmValidationError, "non-instruction"):
            validate_encoded_bytecode([30, 2, 20], {"JUMP": 30, "RETURN": 20}, profile)


if __name__ == "__main__":
    unittest.main()
