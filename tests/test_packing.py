from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from benchmarks.packing_runner import (
    PACKING_SOURCE,
    UNUSED_SOURCE,
    _capture,
    _decode_count,
    _instrument_decode_count,
)
from structural_analyzer import analyze_structure


class PackingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.table = _capture(PACKING_SOURCE, False)
        cls.packed = _capture(PACKING_SOURCE, True)

    def test_matched_representations_preserve_program_words(self) -> None:
        self.assertEqual(self.table.function.code, self.packed.function.code)
        self.assertEqual(self.table.opcodes, self.packed.opcodes)
        self.assertFalse(self.table.require_profile().packed_bytecode)
        self.assertTrue(self.packed.require_profile().packed_bytecode)

    def test_packed_decoder_captures_string_byte_once(self) -> None:
        self.assertEqual(1, self.packed.source.count("=string.byte"))
        self.assertEqual(0, self.table.source.count("=string.byte"))

    def test_packing_does_not_hide_words_or_boundaries_from_frozen_analyzer(self) -> None:
        table = analyze_structure(self.table.source)
        packed = analyze_structure(self.packed.source)
        self.assertEqual(table.code_words, packed.code_words)
        self.assertEqual(table.instruction_boundaries, packed.instruction_boundaries)

    @unittest.skipUnless(shutil.which("lua"), "Lua interpreter is not installed")
    def test_lazy_cache_decodes_once_and_unused_function_zero_times(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            called = _decode_count(
                Path(shutil.which("lua") or "lua"),
                _instrument_decode_count(self.packed),
                root / "called.lua",
            )
            unused_capture = _capture(UNUSED_SOURCE, True)
            unused = _decode_count(
                Path(shutil.which("lua") or "lua"),
                _instrument_decode_count(unused_capture),
                root / "unused.lua",
            )
        self.assertEqual(1, called)
        self.assertEqual(0, unused)


if __name__ == "__main__":
    unittest.main()
