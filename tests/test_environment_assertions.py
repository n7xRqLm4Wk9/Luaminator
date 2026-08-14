from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from lurith import Obfuscator


class EnvironmentAssertionTests(unittest.TestCase):
    def test_assertions_are_disabled_by_default(self) -> None:
        result = Obfuscator("high", "luau", seed=4).obfuscate("return 1")
        self.assertEqual("off", result.environment_assertions)
        self.assertNotIn("workspace==nil", result.source)

    def test_roblox_capability_assertion_is_optional_and_opaque(self) -> None:
        result = Obfuscator(
            "high",
            "luau",
            seed=4,
            environment_assertions="roblox",
        ).obfuscate("return 1")
        self.assertEqual("roblox", result.environment_assertions)
        self.assertIn("game", result.source)
        self.assertIn("workspace", result.source)
        self.assertNotIn("Roblox environment", result.source)

    @unittest.skipUnless(shutil.which("lua"), "Lua interpreter is not installed")
    def test_capability_assertion_fails_without_globals_and_passes_with_them(self) -> None:
        runtime = shutil.which("lua")
        assert runtime is not None
        result = Obfuscator(
            "high",
            "lua51",
            seed=5,
            environment_assertions="roblox",
        ).obfuscate('print("ok")')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "assertions.lua")
            path.write_text(result.source, encoding="utf-8")
            missing = subprocess.run([runtime, str(path)], capture_output=True, text=True)
            present = subprocess.run(
                [runtime, "-e", f'game={{}};workspace={{}};task={{}};dofile("{path}")'],
                capture_output=True,
                text=True,
            )
        self.assertNotEqual(0, missing.returncode)
        self.assertEqual(0, present.returncode, present.stderr)
        self.assertEqual("ok\n", present.stdout)


if __name__ == "__main__":
    unittest.main()
