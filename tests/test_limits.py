from __future__ import annotations

import unittest

from lurith.limits import DEFAULT_LIMITS, ResourceLimitError, check_source_size

try:
    from bot import MAX_INPUT_BYTES
except ImportError:
    MAX_INPUT_BYTES = None


class LimitTests(unittest.TestCase):
    def test_engine_accepts_exactly_five_mibibytes(self) -> None:
        source = "a" * (5 * 1024 * 1024)
        check_source_size(source, DEFAULT_LIMITS)

    def test_engine_rejects_more_than_five_mibibytes(self) -> None:
        source = "a" * (5 * 1024 * 1024 + 1)
        with self.assertRaises(ResourceLimitError):
            check_source_size(source, DEFAULT_LIMITS)

    @unittest.skipIf(MAX_INPUT_BYTES is None, "discord.py is not installed")
    def test_bot_and_engine_limits_match(self) -> None:
        self.assertEqual(DEFAULT_LIMITS.max_source_bytes, MAX_INPUT_BYTES)


if __name__ == "__main__":
    unittest.main()
