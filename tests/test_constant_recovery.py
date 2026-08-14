from __future__ import annotations

import random
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from benchmarks.constant_runner import TARGETS
from constant_recovery import scan_constants
from lurith import Obfuscator
from lurith.vm_profile import create_vm_profile
from lurith.vm_runtime import _runtime_constant_source

SOURCE = """--@lurith-vm
local function values()
    return 314159, 12345.6789012345, 0xC0FFEE, 9007199254740991
end
print(values())
"""


class ConstantRecoveryTests(unittest.TestCase):
    def test_medium_and_higher_route_finite_numbers_through_protected_strings(self) -> None:
        low = create_vm_profile(random.Random(1), 0)
        medium = create_vm_profile(random.Random(1), 2)
        self.assertEqual("314159", _runtime_constant_source("314159", low))
        protected = _runtime_constant_source("314159", medium)
        self.assertEqual('tonumber("314159")', protected)
        self.assertEqual('tonumber("12648430")', _runtime_constant_source("0xC0FFEE", medium))

    def test_nonfinite_numeric_literal_is_left_direct_and_documented(self) -> None:
        medium = create_vm_profile(random.Random(1), 2)
        self.assertEqual("1e309", _runtime_constant_source("1e309", medium))

    def test_final_straightforward_scanner_no_longer_finds_fixed_numeric_targets(self) -> None:
        result = Obfuscator("high", "lua51", seed=432005).obfuscate(SOURCE)
        scans = {scan.target_id: scan for scan in scan_constants(result.source, TARGETS)}
        for target in ("integer", "decimal", "large-integer", "hexadecimal"):
            self.assertFalse(scans[target].recovered, target)

    @unittest.skipUnless(shutil.which("lua"), "Lua interpreter is not installed")
    def test_numeric_runtime_values_match_original(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root / "original.lua"
            original.write_text(SOURCE, encoding="utf-8")
            expected = subprocess.run(["lua", str(original)], capture_output=True, check=True)
            for config in ("medium", "high", "very-high"):
                with self.subTest(config=config):
                    result = Obfuscator(config, "lua51", seed=432005).obfuscate(SOURCE)
                    output = root / f"{config}.lua"
                    output.write_text(result.source, encoding="utf-8")
                    actual = subprocess.run(["lua", str(output)], capture_output=True)
                    self.assertEqual(0, actual.returncode, actual.stderr)
                    self.assertEqual(expected.stdout, actual.stdout)


if __name__ == "__main__":
    unittest.main()
