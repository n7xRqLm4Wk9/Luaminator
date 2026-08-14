from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from publish_to_github import replace_checkout, should_exclude


class PublisherTests(unittest.TestCase):
    def test_sensitive_and_generated_paths_are_excluded(self) -> None:
        for name in (
            ".download.lock",
            ".env",
            ".git",
            ".tree-sitter",
            ".venv",
            "benchmark-results",
            "bundles",
            "data",
            "logs",
            "runs",
            "__pycache__",
            "release.zip",
            "module.pyc",
        ):
            self.assertTrue(should_exclude(Path(name)), name)
        self.assertFalse(should_exclude(Path("fly.toml")))

    def test_checkout_replacement_preserves_git_and_drops_old_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            checkout = root / "checkout"
            source.mkdir()
            checkout.mkdir()
            (source / "bot.py").write_text("new", encoding="utf-8")
            (source / ".env").write_text("secret", encoding="utf-8")
            (source / "data").mkdir()
            (source / "data" / "state.json").write_text("{}", encoding="utf-8")
            (checkout / ".git").mkdir()
            (checkout / "old.txt").write_text("old", encoding="utf-8")

            replace_checkout(source, checkout)

            self.assertTrue((checkout / ".git").is_dir())
            self.assertEqual("new", (checkout / "bot.py").read_text(encoding="utf-8"))
            self.assertFalse((checkout / "old.txt").exists())
            self.assertFalse((checkout / ".env").exists())
            self.assertFalse((checkout / "data").exists())


if __name__ == "__main__":
    unittest.main()
