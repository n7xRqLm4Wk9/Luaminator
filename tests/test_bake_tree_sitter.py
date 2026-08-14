from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.bake_tree_sitter import prefetch_into_cache


class GrammarBakeTests(unittest.TestCase):
    def test_transient_language_pack_bundle_uses_deleted_scratch_directory(self) -> None:
        scratch_paths: list[Path] = []

        def fake_configure(_config: object) -> None:
            scratch = Path.cwd()
            scratch_paths.append(scratch)
            (scratch / "manifest.json").write_text("{}", encoding="utf-8")

        def fake_prefetch(_grammars: list[str]) -> None:
            bundle = Path.cwd() / "bundles" / "bundle.tar.zst"
            bundle.parent.mkdir()
            bundle.write_bytes(b"transient")

        with tempfile.TemporaryDirectory() as temporary:
            cache = Path(temporary) / "cache"
            cache.mkdir()
            with (
                patch("scripts.bake_tree_sitter.configure", side_effect=fake_configure),
                patch("scripts.bake_tree_sitter.prefetch", side_effect=fake_prefetch),
                patch("scripts.bake_tree_sitter.downloaded_languages", return_value=["lua", "luau"]),
            ):
                self.assertEqual({"lua", "luau"}, prefetch_into_cache(cache))

        self.assertEqual(1, len(scratch_paths))
        self.assertFalse(scratch_paths[0].exists())


if __name__ == "__main__":
    unittest.main()
