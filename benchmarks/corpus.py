from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SUPPORTED_DIALECTS = frozenset({"lua51", "luau"})
REQUIRED_CATEGORIES = frozenset(
    {
        "small-program",
        "realistic-program",
        "deeply-nested-code",
        "closures",
        "upvalues",
        "varargs",
        "multiple-returns",
        "recursion",
        "loops",
        "metamethods",
        "unusual-control-flow",
        "numeric-edge-cases",
        "strings",
        "escapes",
        "nested-functions",
    }
)


class CorpusError(ValueError):
    """Raised when the fixed benchmark corpus is incomplete or has changed."""


@dataclass(frozen=True, slots=True)
class CorpusCase:
    case_id: str
    path: Path
    relative_path: str
    dialects: tuple[str, ...]
    categories: tuple[str, ...]
    sha256: str
    expected_stdout: str | dict[str, str]
    timeout_seconds: float

    def source(self) -> str:
        return self.path.read_text(encoding="utf-8")

    def expected_for(self, dialect: str) -> str:
        if isinstance(self.expected_stdout, str):
            return self.expected_stdout
        try:
            return self.expected_stdout[dialect]
        except KeyError as exc:
            raise CorpusError(f"case {self.case_id!r} has no expected output for {dialect}") from exc


@dataclass(frozen=True, slots=True)
class Corpus:
    root: Path
    manifest_path: Path
    baseline_version: str
    description: str
    tamper_case: str
    cases: tuple[CorpusCase, ...]
    fingerprint: str

    def by_id(self, case_id: str) -> CorpusCase:
        for case in self.cases:
            if case.case_id == case_id:
                return case
        raise KeyError(case_id)


def _checked_relative_path(root: Path, value: Any, case_id: str) -> tuple[Path, str]:
    if not isinstance(value, str) or not value:
        raise CorpusError(f"case {case_id!r} has an invalid path")
    candidate = (root / value).resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError as exc:
        raise CorpusError(f"case {case_id!r} escapes the corpus directory") from exc
    if not candidate.is_file():
        raise CorpusError(f"case {case_id!r} source is missing: {candidate}")
    return candidate, value


def _load_case(root: Path, record: Any) -> CorpusCase:
    if not isinstance(record, dict):
        raise CorpusError("every corpus case must be an object")
    case_id = record.get("id")
    if not isinstance(case_id, str) or not case_id:
        raise CorpusError("every corpus case must have a non-empty id")
    path, relative_path = _checked_relative_path(root, record.get("path"), case_id)
    dialects = record.get("dialects")
    if (
        not isinstance(dialects, list)
        or not dialects
        or any(not isinstance(value, str) or value not in SUPPORTED_DIALECTS for value in dialects)
    ):
        raise CorpusError(f"case {case_id!r} has invalid dialects")
    if len(set(dialects)) != len(dialects):
        raise CorpusError(f"case {case_id!r} repeats a dialect")
    categories = record.get("categories")
    if not isinstance(categories, list) or not categories or any(not isinstance(value, str) for value in categories):
        raise CorpusError(f"case {case_id!r} has invalid categories")
    expected = record.get("expected_stdout")
    if not isinstance(expected, (str, dict)):
        raise CorpusError(f"case {case_id!r} has invalid expected_stdout")
    if isinstance(expected, dict) and any(
        dialect not in expected or not isinstance(expected[dialect], str) for dialect in dialects
    ):
        raise CorpusError(f"case {case_id!r} needs expected output for every dialect")
    expected_hash = record.get("sha256")
    actual_hash = hashlib.sha256(path.read_bytes()).hexdigest()
    if expected_hash != actual_hash:
        raise CorpusError(
            f"case {case_id!r} failed its immutable hash check: expected {expected_hash}, got {actual_hash}"
        )
    timeout = record.get("timeout_seconds", 5.0)
    if not isinstance(timeout, (int, float)) or timeout <= 0 or timeout > 120:
        raise CorpusError(f"case {case_id!r} has an invalid timeout")
    return CorpusCase(
        case_id=case_id,
        path=path,
        relative_path=relative_path,
        dialects=tuple(dialects),
        categories=tuple(categories),
        sha256=actual_hash,
        expected_stdout=expected,
        timeout_seconds=float(timeout),
    )


def load_corpus(manifest_path: Path) -> Corpus:
    manifest_path = manifest_path.resolve()
    root = manifest_path.parent
    try:
        raw_manifest = manifest_path.read_bytes()
        manifest = json.loads(raw_manifest)
    except (OSError, json.JSONDecodeError) as exc:
        raise CorpusError(f"unable to read corpus manifest {manifest_path}: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("format") != 1:
        raise CorpusError("unsupported corpus manifest format")
    baseline_version = manifest.get("baseline_version")
    description = manifest.get("description")
    tamper_case = manifest.get("tamper_case")
    records = manifest.get("cases")
    if not isinstance(baseline_version, str) or not baseline_version:
        raise CorpusError("manifest baseline_version is missing")
    if not isinstance(description, str) or not description:
        raise CorpusError("manifest description is missing")
    if not isinstance(tamper_case, str) or not tamper_case:
        raise CorpusError("manifest tamper_case is missing")
    if not isinstance(records, list) or not records:
        raise CorpusError("manifest has no cases")

    cases = tuple(_load_case(root, record) for record in records)
    ids = [case.case_id for case in cases]
    if len(set(ids)) != len(ids):
        raise CorpusError("corpus case ids must be unique")
    if tamper_case not in ids:
        raise CorpusError(f"tamper case {tamper_case!r} does not exist")
    categories = {category for case in cases for category in case.categories}
    missing_categories = REQUIRED_CATEGORIES - categories
    if missing_categories:
        raise CorpusError(f"corpus is missing required categories: {', '.join(sorted(missing_categories))}")
    covered_dialects = {dialect for case in cases for dialect in case.dialects}
    if covered_dialects != SUPPORTED_DIALECTS:
        raise CorpusError("corpus must cover both lua51 and luau")

    digest = hashlib.sha256()
    digest.update(raw_manifest)
    digest.update(b"\0")
    for case in cases:
        digest.update(case.relative_path.encode("utf-8"))
        digest.update(b"\0")
        digest.update(case.path.read_bytes())
        digest.update(b"\0")
    return Corpus(
        root=root,
        manifest_path=manifest_path,
        baseline_version=baseline_version,
        description=description,
        tamper_case=tamper_case,
        cases=cases,
        fingerprint=digest.hexdigest(),
    )
