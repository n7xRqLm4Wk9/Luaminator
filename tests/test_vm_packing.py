from __future__ import annotations

import random
import unittest

from lurith.lexer import decode_lua_string
from lurith.vm_packing import (
    BytecodePackingError,
    lua_binary_literal,
    pack_words,
    unpack_words,
    validate_packed_round_trip,
)
from lurith.vm_profile import create_vm_profile


class VmPackingTests(unittest.TestCase):
    def test_varint_boundaries_round_trip(self) -> None:
        words = [0, 1, 127, 128, 129, 16_383, 16_384, 1_000_002, 2_147_483_647]
        packed = validate_packed_round_trip(words)
        self.assertEqual(words, unpack_words(packed))
        self.assertLess(len(packed), len(words) * 4)

    def test_lua_literal_preserves_packed_bytes(self) -> None:
        packed = pack_words([0, 127, 128, 65_535, 1_000_002])
        self.assertEqual(packed, decode_lua_string(lua_binary_literal(packed)))

    def test_invalid_words_and_truncation_are_rejected(self) -> None:
        with self.assertRaises(BytecodePackingError):
            pack_words([-1])
        with self.assertRaisesRegex(BytecodePackingError, "truncated"):
            unpack_words(b"\x80")

    def test_packing_is_explicit_after_tradeoff_audit(self) -> None:
        profiles = [create_vm_profile(random.Random(seed), 4) for seed in range(100)]
        self.assertEqual({False}, {profile.packed_bytecode for profile in profiles})
        self.assertTrue(create_vm_profile(random.Random(4), 4, "packed").packed_bytecode)


if __name__ == "__main__":
    unittest.main()
