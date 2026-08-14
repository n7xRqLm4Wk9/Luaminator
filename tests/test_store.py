from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from lurith.store import BlacklistStore, PersistentCooldownStore, UsageStatsStore, UserConfigStore


class UserConfigStoreTests(unittest.TestCase):
    def test_selection_persists_and_deletes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "configs.json")
            store = UserConfigStore(path)
            store.set(123, "high")
            self.assertEqual("high", UserConfigStore(path).get(123, "normal"))
            self.assertTrue(store.delete(123))
            self.assertEqual("normal", UserConfigStore(path).get(123, "normal"))

    def test_selection_store_supports_a_separate_allowed_value_set(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "families.json")
            allowed = {"auto", "classic", "packed"}
            store = UserConfigStore(path, allowed_values=allowed)
            store.set(42, "packed")
            self.assertEqual("packed", UserConfigStore(path, allowed_values=allowed).get(42, "auto"))
            with self.assertRaises(ValueError):
                store.set(42, "very-high")

    def test_invalid_file_entries_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "configs.json")
            path.write_text(json.dumps({"123": "invalid", "abc": "high", "456": "low"}), encoding="utf-8")
            store = UserConfigStore(path)
            self.assertEqual("fallback", store.get(123, "fallback"))
            self.assertEqual("low", store.get(456, "fallback"))

    @unittest.skipIf(os.name == "nt", "POSIX file modes are not enforced on Windows")
    def test_atomic_state_files_are_private_and_leave_no_temporary_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "configs.json"
            UserConfigStore(path).set(123, "high")
            self.assertEqual(0o600, path.stat().st_mode & 0o777)
            self.assertEqual([], list(root.glob(f".{path.name}.*.tmp")))

    def test_entry_limit_evicts_oldest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = UserConfigStore(Path(directory, "configs.json"), max_entries=2)
            store.set(1, "low")
            store.set(2, "normal")
            store.set(3, "high")
            self.assertEqual("missing", store.get(1, "missing"))
            self.assertEqual("normal", store.get(2, "missing"))
            self.assertEqual("high", store.get(3, "missing"))

    def test_persistent_cooldown_is_exactly_ten_seconds(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "cooldowns.json")
            store = PersistentCooldownStore(path, window_seconds=10.0)
            self.assertEqual(0.0, store.try_acquire(123, now=100.0))
            self.assertEqual(6.0, store.try_acquire(123, now=104.0))
            reloaded = PersistentCooldownStore(path, window_seconds=10.0)
            self.assertEqual(1.0, reloaded.try_acquire(123, now=109.0))
            self.assertEqual(0.0, reloaded.try_acquire(123, now=110.0))
            self.assertTrue(reloaded.delete(123))
            self.assertEqual(0.0, reloaded.remaining(123, now=110.0))

    def test_blacklist_persists_and_sanitizes_reason(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "blacklist.json")
            store = BlacklistStore(path)
            entry = store.add(123, "  repeated   abuse  ", 999, now=100.0)
            self.assertEqual("repeated abuse", entry.reason)
            reloaded = BlacklistStore(path)
            self.assertEqual("repeated abuse", reloaded.get(123).reason)
            self.assertEqual(1, len(reloaded))
            self.assertTrue(reloaded.remove(123))
            self.assertIsNone(reloaded.get(123))

    def test_usage_stats_persist_and_reset(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "stats.json")
            store = UsageStatsStore(path)
            store.record_success(100, 250)
            store.record_rejection()
            snapshot = UsageStatsStore(path).snapshot()
            self.assertEqual(1, snapshot["successful_jobs"])
            self.assertEqual(1, snapshot["rejected_jobs"])
            self.assertEqual(100, snapshot["input_bytes"])
            self.assertEqual(250, snapshot["output_bytes"])
            store.reset()
            self.assertEqual(0, store.snapshot()["successful_jobs"])

    def test_invalid_usage_values_fall_back_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "stats.json")
            path.write_text('{"successful_jobs":"broken","rejected_jobs":2}', encoding="utf-8")
            snapshot = UsageStatsStore(path).snapshot()
            self.assertEqual(0, snapshot["successful_jobs"])
            self.assertEqual(2, snapshot["rejected_jobs"])


if __name__ == "__main__":
    unittest.main()
