from __future__ import annotations

import contextlib
import json
import os
import tempfile
import threading
import time
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path

from .config import CONFIGS


def _atomic_write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
        text=True,
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, separators=(",", ":"), sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        with contextlib.suppress(OSError):
            directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            directory_descriptor = os.open(path.parent, directory_flags)
            try:
                os.fsync(directory_descriptor)
            finally:
                os.close(directory_descriptor)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()


class UserConfigStore:
    """Small atomic JSON store for per-user config selections.

    Discord IDs are stored as strings to avoid JSON number interoperability issues. Invalid
    entries are ignored on load, and the file is replaced atomically after each change.
    """

    def __init__(
        self,
        path: str | Path,
        *,
        max_entries: int = 25_000,
        allowed_values: Collection[str] = CONFIGS,
    ) -> None:
        self.path = Path(path)
        self.max_entries = max_entries
        self.allowed_values = frozenset(allowed_values)
        if not self.allowed_values:
            raise ValueError("allowed_values cannot be empty")
        self._lock = threading.Lock()
        self._values = self._load()

    def _load(self) -> dict[str, str]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError, OSError, UnicodeError):
            return {}
        if not isinstance(raw, dict):
            return {}
        valid: dict[str, str] = {}
        for user_id, config in raw.items():
            if str(user_id).isdigit() and config in self.allowed_values:
                valid[str(user_id)] = config
        return dict(list(valid.items())[-self.max_entries :])

    def get(self, user_id: int, default: str) -> str:
        with self._lock:
            return self._values.get(str(user_id), default)

    def set(self, user_id: int, config: str) -> None:
        if config not in self.allowed_values:
            raise ValueError(f"Unknown selection {config!r}")
        key = str(user_id)
        with self._lock:
            if key not in self._values and len(self._values) >= self.max_entries:
                self._values.pop(next(iter(self._values)))
            self._values[key] = config
            self._save_locked()

    def delete(self, user_id: int) -> bool:
        with self._lock:
            removed = self._values.pop(str(user_id), None) is not None
            if removed:
                self._save_locked()
            return removed

    def __len__(self) -> int:
        with self._lock:
            return len(self._values)

    def _save_locked(self) -> None:
        _atomic_write_json(self.path, self._values)


class PersistentCooldownStore:
    """Atomic per-user cooldowns that survive restarts on persistent storage."""

    def __init__(self, path: str | Path, *, window_seconds: float = 10.0, max_entries: int = 50_000) -> None:
        self.path = Path(path)
        self.window_seconds = window_seconds
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._values = self._load()

    def _load(self) -> dict[str, float]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError, OSError, UnicodeError):
            return {}
        if not isinstance(raw, dict):
            return {}
        valid = {
            str(user_id): float(timestamp)
            for user_id, timestamp in raw.items()
            if str(user_id).isdigit() and isinstance(timestamp, int | float)
        }
        return dict(sorted(valid.items(), key=lambda item: item[1])[-self.max_entries :])

    def try_acquire(self, user_id: int, *, now: float | None = None) -> float:
        current = time.time() if now is None else now
        key = str(user_id)
        with self._lock:
            previous = self._values.get(key)
            if previous is not None:
                remaining = self.window_seconds - (current - previous)
                if remaining > 0:
                    return min(remaining, self.window_seconds)
            if key not in self._values and len(self._values) >= self.max_entries:
                oldest = min(self._values, key=self._values.__getitem__)
                self._values.pop(oldest, None)
            self._values[key] = current
            self._save_locked()
            return 0.0

    def remaining(self, user_id: int, *, now: float | None = None) -> float:
        current = time.time() if now is None else now
        with self._lock:
            previous = self._values.get(str(user_id))
            if previous is None:
                return 0.0
            return max(0.0, min(self.window_seconds, self.window_seconds - (current - previous)))

    def delete(self, user_id: int) -> bool:
        with self._lock:
            removed = self._values.pop(str(user_id), None) is not None
            if removed:
                self._save_locked()
            return removed

    def __len__(self) -> int:
        with self._lock:
            return len(self._values)

    def _save_locked(self) -> None:
        _atomic_write_json(self.path, self._values)


@dataclass(frozen=True, slots=True)
class BlacklistEntry:
    user_id: int
    reason: str
    added_by: int
    added_at: float


class BlacklistStore:
    """Persistent owner-managed deny list for Discord user IDs."""

    def __init__(self, path: str | Path, *, max_entries: int = 100_000) -> None:
        self.path = Path(path)
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._values = self._load()

    def _load(self) -> dict[str, BlacklistEntry]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError, OSError, UnicodeError):
            return {}
        if not isinstance(raw, dict):
            return {}
        entries: dict[str, BlacklistEntry] = {}
        for user_id, value in raw.items():
            if not str(user_id).isdigit() or not isinstance(value, dict):
                continue
            try:
                entry = BlacklistEntry(
                    user_id=int(user_id),
                    reason=str(value.get("reason", "No reason supplied"))[:300],
                    added_by=int(value.get("added_by", 0)),
                    added_at=float(value.get("added_at", 0)),
                )
            except (TypeError, ValueError):
                continue
            entries[str(entry.user_id)] = entry
        ordered = sorted(entries.values(), key=lambda entry: entry.added_at)
        return {str(entry.user_id): entry for entry in ordered[-self.max_entries :]}

    def get(self, user_id: int) -> BlacklistEntry | None:
        with self._lock:
            return self._values.get(str(user_id))

    def add(self, user_id: int, reason: str, added_by: int, *, now: float | None = None) -> BlacklistEntry:
        if user_id <= 0 or added_by <= 0:
            raise ValueError("Discord user IDs must be positive integers")
        clean_reason = " ".join(reason.split())[:300] or "No reason supplied"
        entry = BlacklistEntry(user_id, clean_reason, added_by, time.time() if now is None else now)
        with self._lock:
            if str(user_id) not in self._values and len(self._values) >= self.max_entries:
                oldest = min(self._values.values(), key=lambda value: value.added_at)
                self._values.pop(str(oldest.user_id), None)
            self._values[str(user_id)] = entry
            self._save_locked()
        return entry

    def remove(self, user_id: int) -> bool:
        with self._lock:
            removed = self._values.pop(str(user_id), None) is not None
            if removed:
                self._save_locked()
            return removed

    def entries(self) -> list[BlacklistEntry]:
        with self._lock:
            return sorted(self._values.values(), key=lambda entry: entry.added_at, reverse=True)

    def __len__(self) -> int:
        with self._lock:
            return len(self._values)

    def _save_locked(self) -> None:
        payload = {
            user_id: {
                "reason": entry.reason,
                "added_by": entry.added_by,
                "added_at": entry.added_at,
            }
            for user_id, entry in self._values.items()
        }
        _atomic_write_json(self.path, payload)


class UsageStatsStore:
    """Small persistent aggregate counters; no source or URL contents are stored."""

    _DEFAULTS = {
        "successful_jobs": 0,
        "rejected_jobs": 0,
        "input_bytes": 0,
        "output_bytes": 0,
    }

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._values = self._load()

    def _load(self) -> dict[str, int]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError, OSError, UnicodeError):
            return dict(self._DEFAULTS)
        if not isinstance(raw, dict):
            return dict(self._DEFAULTS)
        values: dict[str, int] = {}
        for key, default in self._DEFAULTS.items():
            try:
                values[key] = max(0, int(raw.get(key, default)))
            except (TypeError, ValueError):
                values[key] = default
        return values

    def record_success(self, input_bytes: int, output_bytes: int) -> None:
        with self._lock:
            self._values["successful_jobs"] += 1
            self._values["input_bytes"] += max(0, input_bytes)
            self._values["output_bytes"] += max(0, output_bytes)
            self._save_locked()

    def record_rejection(self) -> None:
        with self._lock:
            self._values["rejected_jobs"] += 1
            self._save_locked()

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return dict(self._values)

    def reset(self) -> None:
        with self._lock:
            self._values = dict(self._DEFAULTS)
            self._save_locked()

    def _save_locked(self) -> None:
        _atomic_write_json(self.path, self._values)
