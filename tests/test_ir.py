from __future__ import annotations

import unittest

from lurith.ir import IRBuilder


class IrTests(unittest.TestCase):
    def test_labels_assemble_to_one_based_instruction_offsets(self) -> None:
        builder = IRBuilder()
        loop = builder.new_label()
        end = builder.new_label()
        builder.mark(loop)
        builder.emit("CONST", 1)
        builder.emit("JFALSE_POP", end)
        builder.emit("JUMP", loop)
        builder.mark(end)
        builder.emit("RETURN")
        code = builder.assemble({"CONST": 10, "JFALSE_POP": 20, "JUMP": 30, "RETURN": 40})
        self.assertEqual([10, 1, 20, 7, 30, 1, 40], code)

    def test_constants_and_externals_are_deduplicated(self) -> None:
        builder = IRBuilder()
        self.assertEqual(builder.constant('"x"'), builder.constant('"x"'))
        self.assertEqual(builder.external("math"), builder.external("math"))
        self.assertEqual(['"x"'], builder.program.constants)
        self.assertEqual(["math"], builder.program.externals)

    def test_operand_encoder_applies_after_label_resolution(self) -> None:
        builder = IRBuilder()
        target = builder.new_label()
        builder.emit("JUMP", target)
        builder.mark(target)
        builder.emit("RETURN")
        code = builder.assemble({"JUMP": 1, "RETURN": 2}, encode_operand=lambda value: value * 7 + 3)
        self.assertEqual([1, 24, 2], code)

    def test_unmarked_label_is_rejected(self) -> None:
        builder = IRBuilder()
        missing = builder.new_label()
        builder.emit("JUMP", missing)
        with self.assertRaises(ValueError):
            builder.assemble({"JUMP": 1})


if __name__ == "__main__":
    unittest.main()
