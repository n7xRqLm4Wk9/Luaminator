from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
from dataclasses import asdict, dataclass
from itertools import combinations
from pathlib import Path
from statistics import fmean
from typing import Any

from lurith.lexer import LexError, lex
from structural_analyzer import analyze_structure

KNOWN_RUNTIME_FINGERPRINTS = (
    "invalid function bytecode",
    "too many VM call arguments",
    "Lurith VM integrity check failed",
    "'for' step is zero",
    "@lurith-vm",
)


@dataclass(frozen=True, slots=True)
class AuditReport:
    watermark_present: bool
    stable_fingerprints: tuple[str, ...]
    numeric_table_runs: int
    packed_blob_runs: int
    while_dispatch_markers: int
    repeat_dispatch_markers: int
    string_byte_calls: int
    token_count: int
    identifier_count: int
    unique_identifier_count: int
    identifier_style_counts: tuple[tuple[str, int], ...]
    identifier_entropy_bits: float
    normalized_token_sha256: str
    normalized_shingle_count: int
    structural_runtime_recovered: bool
    recovered_dispatcher: str | None
    recovered_bootstrap: str | None
    recovered_packing: bool | None
    recovered_record_fields: int
    recovered_code_words: int
    recovered_instruction_boundaries: int
    recovered_constants: int
    canonical_instruction_fingerprint: str | None

    @property
    def failed(self) -> bool:
        return bool(self.stable_fingerprints)


@dataclass(frozen=True, slots=True)
class CorpusAuditReport:
    samples: int
    normalized_fingerprints: int
    profile_feature_fingerprints: int
    repeated_profile_fingerprint_groups: int
    mean_token_shingle_similarity: float | None
    maximum_token_shingle_similarity: float | None
    mean_bootstrap_similarity: float | None
    maximum_bootstrap_similarity: float | None
    mean_identifier_overlap: float | None
    maximum_identifier_overlap: float | None
    dispatcher_distribution: tuple[tuple[str, int], ...]
    packing_distribution: tuple[tuple[str, int], ...]
    structural_runtime_recovery_rate: float
    record_field_recovery_mean: float
    instruction_boundary_recovery_mean: float
    constant_pool_recovery_mean: float
    canonical_instruction_fingerprints: int
    feature_groups: tuple[tuple[str, int], ...]


def _normalized_tokens(source: str) -> tuple[list[str], list[str]]:
    normalized = []
    identifiers = []
    for token in lex(source):
        if token.kind in {"whitespace", "comment"}:
            continue
        if token.kind == "identifier":
            identifiers.append(token.value)
            normalized.append("<ID>")
        elif token.kind == "number":
            normalized.append("<NUM>")
        elif token.kind == "string":
            normalized.append("<STR>")
        else:
            normalized.append(token.value)
    return normalized, identifiers


def _identifier_style(name: str) -> str:
    if name.startswith("_"):
        return "underscore"
    if name and name[0] in "lI" and set(name) <= set("lIOo"):
        return "confusable"
    if name.isascii() and name[:1].isalpha() and name.isalnum():
        return "alpha"
    return "other"


def _entropy(names: list[str]) -> float:
    text = "".join(names)
    if not text:
        return 0.0
    counts = {character: text.count(character) for character in set(text)}
    return -sum((count / len(text)) * math.log2(count / len(text)) for count in counts.values())


def _shingles(tokens: list[str], width: int = 7) -> set[tuple[str, ...]]:
    if len(tokens) < width:
        return {tuple(tokens)} if tokens else set()
    return {tuple(tokens[index : index + width]) for index in range(len(tokens) - width + 1)}


def _jaccard(left: set[Any], right: set[Any]) -> float:
    union = left | right
    return len(left & right) / len(union) if union else 1.0


def _feature_fingerprint(report: AuditReport) -> str:
    material = (
        report.while_dispatch_markers,
        report.repeat_dispatch_markers,
        report.string_byte_calls,
        report.numeric_table_runs,
        report.packed_blob_runs,
        report.recovered_dispatcher,
        report.recovered_bootstrap,
        report.recovered_packing,
        report.recovered_record_fields,
        report.recovered_instruction_boundaries,
    )
    return hashlib.sha256(repr(material).encode()).hexdigest()


def audit_source(source: str) -> AuditReport:
    fingerprints = tuple(value for value in KNOWN_RUNTIME_FINGERPRINTS if value in source)
    try:
        normalized, identifiers = _normalized_tokens(source)
    except LexError:
        normalized, identifiers = [], []
    styles: dict[str, int] = {}
    for identifier in identifiers:
        style = _identifier_style(identifier)
        styles[style] = styles.get(style, 0) + 1
    normalized_material = "\x1f".join(normalized)
    structural = analyze_structure(source)
    structural_recovered = structural.dispatcher is not None
    canonical = structural.canonical_fingerprint if structural_recovered else None
    return AuditReport(
        watermark_present="[Obfuscated using Lurith" in source,
        stable_fingerprints=fingerprints,
        numeric_table_runs=len(re.findall(r"(?:-?\d+,){20,}", source)),
        packed_blob_runs=len(re.findall(r"(?:\\\d{3}){20,}", source)),
        while_dispatch_markers=source.count("while true do"),
        repeat_dispatch_markers=source.count("repeat"),
        string_byte_calls=source.count("string.byte"),
        token_count=len(normalized),
        identifier_count=len(identifiers),
        unique_identifier_count=len(set(identifiers)),
        identifier_style_counts=tuple(sorted(styles.items())),
        identifier_entropy_bits=_entropy(identifiers),
        normalized_token_sha256=hashlib.sha256(normalized_material.encode()).hexdigest(),
        normalized_shingle_count=len(_shingles(normalized)),
        structural_runtime_recovered=structural_recovered,
        recovered_dispatcher=structural.dispatcher,
        recovered_bootstrap=structural.bootstrap,
        recovered_packing=structural.packed,
        recovered_record_fields=structural.record_field_count,
        recovered_code_words=len(structural.code_words),
        recovered_instruction_boundaries=len(structural.instruction_boundaries),
        recovered_constants=len(structural.constants),
        canonical_instruction_fingerprint=canonical,
    )


def audit_corpus(
    sources: list[str],
    *,
    labels: list[str] | None = None,
    bootstrap_sources: list[str] | None = None,
) -> CorpusAuditReport:
    if not sources:
        raise ValueError("audit corpus cannot be empty")
    if labels is not None and len(labels) != len(sources):
        raise ValueError("labels must match source count")
    if bootstrap_sources is not None and len(bootstrap_sources) != len(sources):
        raise ValueError("bootstrap_sources must match source count")
    reports = [audit_source(source) for source in sources]
    normalized = [_normalized_tokens(source)[0] for source in sources]
    shingles = [_shingles(tokens) for tokens in normalized]
    similarities = [_jaccard(shingles[left], shingles[right]) for left, right in combinations(range(len(sources)), 2)]
    identifier_sets = [set(_normalized_tokens(source)[1]) for source in sources]
    identifier_overlap = [
        _jaccard(identifier_sets[left], identifier_sets[right]) for left, right in combinations(range(len(sources)), 2)
    ]
    bootstrap_similarity = []
    if bootstrap_sources is not None:
        bootstrap_shingles = [_shingles(_normalized_tokens(source)[0]) for source in bootstrap_sources]
        bootstrap_similarity = [
            _jaccard(bootstrap_shingles[left], bootstrap_shingles[right])
            for left, right in combinations(range(len(sources)), 2)
        ]
    feature_fingerprints = [_feature_fingerprint(report) for report in reports]
    feature_counts = {value: feature_fingerprints.count(value) for value in set(feature_fingerprints)}
    dispatchers: dict[str, int] = {}
    packing: dict[str, int] = {}
    for report in reports:
        dispatcher = report.recovered_dispatcher or "unrecovered"
        dispatchers[dispatcher] = dispatchers.get(dispatcher, 0) + 1
        packed = (
            "packed" if report.recovered_packing else "table" if report.recovered_packing is False else "unrecovered"
        )
        packing[packed] = packing.get(packed, 0) + 1
    if labels is None:
        labels = ["unlabelled"] * len(sources)
    groups: dict[str, int] = {}
    for label, fingerprint in zip(labels, feature_fingerprints, strict=True):
        key = f"{label}:{fingerprint}"
        groups[key] = groups.get(key, 0) + 1
    recovered = [report for report in reports if report.structural_runtime_recovered]
    return CorpusAuditReport(
        samples=len(sources),
        normalized_fingerprints=len({report.normalized_token_sha256 for report in reports}),
        profile_feature_fingerprints=len(set(feature_fingerprints)),
        repeated_profile_fingerprint_groups=sum(count > 1 for count in feature_counts.values()),
        mean_token_shingle_similarity=fmean(similarities) if similarities else None,
        maximum_token_shingle_similarity=max(similarities) if similarities else None,
        mean_bootstrap_similarity=fmean(bootstrap_similarity) if bootstrap_similarity else None,
        maximum_bootstrap_similarity=max(bootstrap_similarity) if bootstrap_similarity else None,
        mean_identifier_overlap=fmean(identifier_overlap) if identifier_overlap else None,
        maximum_identifier_overlap=max(identifier_overlap) if identifier_overlap else None,
        dispatcher_distribution=tuple(sorted(dispatchers.items())),
        packing_distribution=tuple(sorted(packing.items())),
        structural_runtime_recovery_rate=len(recovered) / len(reports),
        record_field_recovery_mean=fmean(report.recovered_record_fields / 8 for report in reports),
        instruction_boundary_recovery_mean=fmean(report.recovered_instruction_boundaries for report in reports),
        constant_pool_recovery_mean=fmean(report.recovered_constants for report in reports),
        canonical_instruction_fingerprints=len(
            {
                report.canonical_instruction_fingerprint
                for report in recovered
                if report.canonical_instruction_fingerprint
            }
        ),
        feature_groups=tuple(sorted(groups.items())),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit Lurith output for stable anchors and structural leakage.")
    parser.add_argument("file", type=Path)
    parser.add_argument("--strict", action="store_true", help="Return nonzero when stable fingerprints are found")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    source = args.file.read_text(encoding="utf-8")
    report = audit_source(source)
    if args.json:
        print(json.dumps(asdict(report), indent=2, sort_keys=True))
    else:
        print(f"watermark: {'yes' if report.watermark_present else 'no'}")
        print(f"stable runtime fingerprints: {len(report.stable_fingerprints)}")
        for fingerprint in report.stable_fingerprints:
            print(f"  - {fingerprint}")
        print(f"long numeric table runs: {report.numeric_table_runs}")
        print(f"packed escaped-byte runs: {report.packed_blob_runs}")
        print(f"while markers: {report.while_dispatch_markers}")
        print(f"repeat markers: {report.repeat_dispatch_markers}")
        print(f"string.byte calls: {report.string_byte_calls}")
        print(f"tokens: {report.token_count}")
        print(f"identifiers: {report.unique_identifier_count}/{report.identifier_count} unique/total")
        print(f"identifier entropy: {report.identifier_entropy_bits:.3f} bits/character")
        print(f"normalized token fingerprint: {report.normalized_token_sha256}")
        print(f"structural runtime recovered: {report.structural_runtime_recovered}")
        print(f"dispatcher/bootstrap: {report.recovered_dispatcher}/{report.recovered_bootstrap}")
        print(f"record fields: {report.recovered_record_fields}/8")
        print(
            f"code/boundaries/constants: {report.recovered_code_words}/"
            f"{report.recovered_instruction_boundaries}/{report.recovered_constants}"
        )
    if args.strict and report.failed:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
