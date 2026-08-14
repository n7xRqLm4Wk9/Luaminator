from __future__ import annotations

import random
import unittest

from lurith.ir import ProgramIR
from lurith.vm_integrity import _integrity_checksum, _number_integrity_values
from lurith.vm_profile import create_vm_profile
from lurith.vm_types import CompiledFunction


def compiled(*, guard: int, constant: str) -> CompiledFunction:
    return CompiledFunction(
        handle=12345,
        guard_token=guard,
        sentinel_words=((1, 17), (3, 29)),
        constant_canaries=(),
        code=[17, 1, 29],
        program=ProgramIR(constants=[constant], local_count=1, parameter_count=1),
        parameters=["value"],
        has_vararg=False,
        body_start=0,
        body_end=1,
    )


class IntegrityV2Tests(unittest.TestCase):
    def test_wrapper_guard_changes_expected_checksum(self) -> None:
        profile = create_vm_profile(random.Random(7), 4)
        self.assertNotEqual(
            _integrity_checksum(compiled(guard=111, constant="1.5"), profile),
            _integrity_checksum(compiled(guard=112, constant="1.5"), profile),
        )

    def test_numeric_constants_have_canonical_integrity_material(self) -> None:
        self.assertNotEqual(_number_integrity_values("1.5", 9), _number_integrity_values("1.6", 9))
        self.assertEqual(_number_integrity_values("0x10", 9), _number_integrity_values("16", 9))
        self.assertEqual(_number_integrity_values("0b10000", 9), _number_integrity_values("16", 9))

    def test_sentinel_mutation_changes_checksum(self) -> None:
        profile = create_vm_profile(random.Random(8), 4)
        original = compiled(guard=111, constant='"x"')
        changed = CompiledFunction(
            handle=original.handle,
            guard_token=original.guard_token,
            sentinel_words=((1, 18), (3, 29)),
            constant_canaries=(),
            code=original.code,
            program=original.program,
            parameters=original.parameters,
            has_vararg=False,
            body_start=0,
            body_end=1,
        )
        self.assertNotEqual(_integrity_checksum(original, profile), _integrity_checksum(changed, profile))


if __name__ == "__main__":
    unittest.main()
