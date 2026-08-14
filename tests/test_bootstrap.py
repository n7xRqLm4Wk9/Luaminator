from __future__ import annotations

import random
import unittest

from lurith.function_vm import virtualize_annotated_functions
from lurith.syntax import require_valid_syntax

SOURCE = """--@lurith-vm
local function calculate(value)
    local total = value + 1
    return total
end
return calculate(2)
"""


class BootstrapTests(unittest.TestCase):
    def test_high_profiles_emit_all_bootstrap_shapes(self) -> None:
        tree = require_valid_syntax(SOURCE, "lua51")
        profiles = set()
        for seed in range(80):
            result = virtualize_annotated_functions(
                SOURCE,
                tree,
                random.Random(seed),
                anti_tamper_mode="always",
                polymorphism_level=4,
                superinstruction_level=2,
            )
            assert result.profile is not None
            bootstrap = next(part for part in result.profile.split("/") if part.startswith("bootstrap:"))
            profiles.add(bootstrap.split(":", 1)[1])
            self.assertNotIn("@lurith-vm", result.source)
        self.assertEqual({"direct", "iife", "closure", "state"}, profiles)

    def test_decoy_handler_count_is_reported_by_profile(self) -> None:
        tree = require_valid_syntax(SOURCE, "lua51")
        result = virtualize_annotated_functions(
            SOURCE,
            tree,
            random.Random(19),
            anti_tamper_mode="always",
            polymorphism_level=4,
        )
        assert result.profile is not None
        decoys = next(part for part in result.profile.split("/") if part.startswith("decoys:"))
        self.assertGreater(int(decoys.split(":", 1)[1]), 0)


if __name__ == "__main__":
    unittest.main()
