from __future__ import annotations

import unittest

from lurith import FunctionVmError, Obfuscator
from lurith.diagnostics import SourceRange, suggestion_for


class DiagnosticTests(unittest.TestCase):
    def test_source_range_formats_single_and_multiple_lines(self) -> None:
        self.assertEqual("line 3:4-9", SourceRange(3, 4, 3, 9).display())
        self.assertEqual("line 3:4 to 5:2", SourceRange(3, 4, 5, 2).display())

    def test_suggestions_are_construct_specific(self) -> None:
        self.assertIn("iterator", suggestion_for("generic for initializer"))
        self.assertIn("captured", suggestion_for("closure capture"))
        self.assertIn("return", suggestion_for("multi-return expansion"))

    def test_forced_rejection_has_range_excerpt_and_fallback_advice(self) -> None:
        source = """--@lurith-vm
local function update(target)
    target.first, target.second = 1, 2
    return target.first
end
"""
        with self.assertRaises(FunctionVmError) as raised:
            Obfuscator("high", "lua51", seed=1).obfuscate(source)
        message = str(raised.exception)
        self.assertIn("line 3:", message)
        self.assertIn("target.first, target.second", message)
        self.assertIn("Suggestion:", message)
        self.assertIn("Automatic mode leaves this function native", message)


if __name__ == "__main__":
    unittest.main()
