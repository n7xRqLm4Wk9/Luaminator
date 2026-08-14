from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lurith.syntax import (
    ParserUnavailableError,
    analyze_syntax,
    grammar_directory,
    reset_parser_cache_for_tests,
    verify_parser_readiness,
)


class ParserReadinessTests(unittest.TestCase):
    def tearDown(self) -> None:
        reset_parser_cache_for_tests()

    def test_real_baked_lua_and_luau_grammars_load(self) -> None:
        ready = verify_parser_readiness()
        self.assertEqual({"lua", "luau"}, set(ready))
        self.assertFalse(analyze_syntax("local value = 1", "lua51").has_errors)
        self.assertFalse(analyze_syntax("local value: number = 1\nvalue += 1", "luau").has_errors)

    def test_missing_baked_cache_is_a_blocking_error(self) -> None:
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict(
                os.environ,
                {"LURITH_TS_GRAMMAR_DIR": directory},
            ),
        ):
            reset_parser_cache_for_tests()
            with self.assertRaisesRegex(ParserUnavailableError, "manifest is missing"):
                verify_parser_readiness()

    def test_corrupted_grammar_is_a_blocking_error(self) -> None:
        source = grammar_directory()
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            for path in source.iterdir():
                shutil.copy2(path, target / path.name)
            grammar = target / "libtree_sitter_luau.so"
            data = bytearray(grammar.read_bytes())
            data[-1] ^= 0xFF
            grammar.write_bytes(data)
            with patch.dict(os.environ, {"LURITH_TS_GRAMMAR_DIR": directory}):
                reset_parser_cache_for_tests()
                with self.assertRaisesRegex(ParserUnavailableError, "integrity check"):
                    verify_parser_readiness()

    def test_manifest_contains_hashes_for_both_grammars(self) -> None:
        manifest = json.loads((grammar_directory() / "lurith-grammars.json").read_text(encoding="utf-8"))
        records = {record["name"]: record for record in manifest["grammars"]}
        self.assertEqual({"lua", "luau"}, set(records))
        for record in records.values():
            self.assertRegex(record["sha256"], r"^[0-9a-f]{64}$")
            self.assertGreater(record["size"], 10_000)


if __name__ == "__main__":
    unittest.main()
