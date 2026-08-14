from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from benchmarks.metamorphic_cases import CASES, corpus_fingerprint
from benchmarks.metamorphic_runner import PROFILES
from lurith import Obfuscator
from lurith.syntax import analyze_syntax


class MetamorphicCorpusTests(unittest.TestCase):
    def test_corpus_ids_categories_and_fingerprint_are_fixed(self) -> None:
        self.assertEqual(13, len(CASES))
        self.assertEqual(len(CASES), len({case.case_id for case in CASES}))
        categories = {category for case in CASES for category in case.categories}
        self.assertTrue(
            {
                "closures",
                "upvalues",
                "varargs",
                "multiple-returns",
                "tail-calls",
                "recursion",
                "coroutines",
                "metamethods",
                "numeric-edge-cases",
                "strings",
                "unusual-control-flow",
                "nested-functions",
                "luau-types",
                "continue",
            }
            <= categories
        )
        self.assertEqual("3b3161541803adca6a1d9916fcd0335ca21fdd3ff5352a542402b0ab131dad51", corpus_fingerprint())

    def test_every_variant_parses_in_each_declared_dialect(self) -> None:
        for case in CASES:
            self.assertGreaterEqual(len(case.variants), 2)
            for dialect in case.dialects:
                for index, source in enumerate(case.variants):
                    with self.subTest(case=case.case_id, dialect=dialect, variant=index):
                        self.assertFalse(analyze_syntax(source, dialect).has_errors)

    def test_every_profile_configuration_is_constructible(self) -> None:
        source = "return 1"
        for profile in PROFILES:
            with self.subTest(profile=profile.profile_id):
                result = Obfuscator(
                    profile.config,
                    "lua51",
                    seed=1,
                    vm_family=profile.vm_family,
                ).obfuscate(source)
                self.assertEqual(profile.vm_family, result.vm_family)

    @unittest.skipUnless(shutil.which("lua") and shutil.which("luau"), "Lua and Luau runtimes are required")
    def test_original_variants_remain_equivalent(self) -> None:
        runtimes = {"lua51": shutil.which("lua"), "luau": shutil.which("luau")}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for case in CASES:
                for dialect in case.dialects:
                    outputs = []
                    for index, source in enumerate(case.variants):
                        path = root / f"{case.case_id}-{dialect}-{index}.lua"
                        path.write_text(source, encoding="utf-8")
                        outputs.append(subprocess.run([runtimes[dialect], str(path)], capture_output=True))
                    with self.subTest(case=case.case_id, dialect=dialect):
                        self.assertTrue(all(output.returncode == 0 for output in outputs))
                        self.assertTrue(all(output.stderr == b"" for output in outputs))
                        self.assertEqual(1, len({output.stdout for output in outputs}))


if __name__ == "__main__":
    unittest.main()
