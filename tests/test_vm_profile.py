from __future__ import annotations

import random
import unittest

from lurith.vm_profile import create_vm_profile, random_identifier


class VmProfileTests(unittest.TestCase):
    def test_high_profiles_cover_multiple_runtime_families(self) -> None:
        profiles = [create_vm_profile(random.Random(seed), 4) for seed in range(100)]
        self.assertEqual({"linear", "binary", "bucket"}, {profile.dispatcher for profile in profiles})
        self.assertEqual({"while", "repeat"}, {profile.loop_style for profile in profiles})
        self.assertEqual({"block", "iife"}, {profile.prelude for profile in profiles})
        self.assertEqual({1, -1}, {profile.stack_direction for profile in profiles})
        self.assertEqual({"rolling", "fletcher"}, {profile.integrity_family for profile in profiles})
        self.assertEqual({"inline", "staged"}, {profile.execution_style for profile in profiles})
        self.assertEqual({"direct", "iife", "closure", "state"}, {profile.bootstrap_shape for profile in profiles})
        self.assertTrue(all(profile.decoy_opcode_count > 0 for profile in profiles))
        self.assertTrue(any(profile.opcode_encoding is not None for profile in profiles))
        self.assertTrue(any(profile.operand_encoding is not None for profile in profiles))
        self.assertTrue(any(profile.register_encoding is not None for profile in profiles))
        self.assertTrue(any(profile.handle_minimum < 0 for profile in profiles))
        self.assertGreater(len({profile.record_order for profile in profiles}), 20)

    def test_affine_encodings_round_trip(self) -> None:
        for seed in range(30):
            profile = create_vm_profile(random.Random(seed), 4)
            for encoding in (profile.opcode_encoding, profile.operand_encoding, profile.register_encoding):
                if encoding is None:
                    continue
                for value in (0, 1, 17, 999, 99_999):
                    encoded = encoding.encode(value)
                    decoded = ((encoded - encoding.increment) * encoding.inverse) % encoding.modulus
                    self.assertEqual(value % encoding.modulus, decoded)

    def test_name_styles_do_not_share_one_prefix_pattern(self) -> None:
        names = {
            style: random_identifier(random.Random(8), set(), style) for style in ("underscore", "confusable", "alpha")
        }
        self.assertTrue(names["underscore"].startswith("_"))
        self.assertIn(names["confusable"][0], "lI")
        self.assertFalse(names["alpha"].startswith("_"))


if __name__ == "__main__":
    unittest.main()
