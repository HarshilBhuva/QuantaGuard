"""Map detected classical primitives to migration recommendations."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .models import Finding


class MappingError(ValueError):
    """Raised for invalid or incomplete primitive mapping files."""


@dataclass(frozen=True, slots=True)
class Recommendation:
    mapping_key: str
    source_primitive: str
    category: str
    replacement: str
    notes: str
    confidence: str
    file: str
    line: int
    snippet: str


class MigrationMapper:
    """Load the project's YAML mapping and resolve each scanner finding."""

    _RSA_SIGNATURE_CALL = re.compile(
        r"\.(?:sign|sign_with_rng|verify|verify_strict)\s*\(", re.IGNORECASE
    )

    def __init__(self, mappings: dict[str, dict[str, str]]) -> None:
        self._mappings = {key.upper(): value for key, value in mappings.items()}

    @classmethod
    def from_yaml(cls, path: Path) -> "MigrationMapper":
        try:
            payload: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise MappingError(f"cannot load mapping file {path}: {exc}") from exc
        if not isinstance(payload, dict) or not payload:
            raise MappingError("mapping file must contain a non-empty YAML mapping")
        normalized: dict[str, dict[str, str]] = {}
        for key, value in payload.items():
            if not isinstance(key, str) or not isinstance(value, dict):
                raise MappingError("each mapping must have a string key and an object value")
            category, replacement = value.get("category"), value.get("replacement")
            notes = value.get("notes", "")
            if not all(isinstance(item, str) and item.strip() for item in (category, replacement)):
                raise MappingError(f"mapping {key!r} requires non-empty category and replacement")
            if not isinstance(notes, str):
                raise MappingError(f"mapping {key!r} notes must be a string")
            normalized[key.upper()] = {
                "category": category,
                "replacement": replacement,
                "notes": notes,
            }
        return cls(normalized)

    def _mapping_key(self, finding: Finding) -> str:
        primitive = finding.primitive.upper()
        if primitive == "RSA" and self._RSA_SIGNATURE_CALL.search(finding.snippet):
            return "RSA-SIGN"
        return primitive

    def map_finding(self, finding: Finding) -> Recommendation:
        key = self._mapping_key(finding)
        mapping = self._mappings.get(key)
        if mapping is None:
            raise MappingError(f"no migration mapping for {key} ({finding.file}:{finding.line})")
        return Recommendation(
            mapping_key=key,
            source_primitive=finding.primitive,
            category=mapping["category"],
            replacement=mapping["replacement"],
            notes=mapping["notes"],
            confidence=finding.confidence,
            file=finding.file,
            line=finding.line,
            snippet=finding.snippet,
        )

    def map_findings(self, findings: list[Finding]) -> list[Recommendation]:
        return [self.map_finding(finding) for finding in findings]
