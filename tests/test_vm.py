from __future__ import annotations

import random
import unittest

from lurith.vm import LiteralVM


class LiteralVmTests(unittest.TestCase):
    def test_round_trip_every_byte_and_runs(self) -> None:
        payload = bytes(range(256)) + b"aaaaabbbbb\x00\xff" + "héllo".encode()
        vm = LiteralVM(random.Random(123), junk_probability=0.5)
        handle = vm.add(payload)
        self.assertGreaterEqual(abs(handle), 4097)
        self.assertEqual(payload, vm.decode(vm.program_for(handle)))

    def test_deduplicates_literals(self) -> None:
        vm = LiteralVM(random.Random(1), junk_probability=0)
        self.assertEqual(vm.add(b"same"), vm.add(b"same"))
        self.assertEqual(1, len(vm.pool))


if __name__ == "__main__":
    unittest.main()
