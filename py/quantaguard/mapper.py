"""Map detected classical primitives to migration recommendations."""

from __future__ import annotations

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
    operation: str
    replacement: str
    notes: str
    protocol_considerations: tuple[str, ...]
    compatibility_checks: tuple[str, ...]
    confidence: str
    file: str
    line: int
    snippet: str


class MigrationMapper:
    """Load the project's YAML mapping and resolve each scanner finding."""

    def __init__(self, mappings: dict[str, dict[str, Any]]) -> None:
        self._mappings = {key.upper(): value for key, value in mappings.items()}

    @staticmethod
    def _string_list(value: Any, field: str, key: str) -> tuple[str, ...]:
        if (
            not isinstance(value, list)
            or not value
            or any(not isinstance(item, str) or not item.strip() for item in value)
        ):
            raise MappingError(f"mapping {key!r} {field} must be a non-empty list of strings")
        return tuple(value)

    @classmethod
    def from_yaml(cls, path: Path) -> MigrationMapper:
        try:
            payload: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise MappingError(f"cannot load mapping file {path}: {exc}") from exc
        if not isinstance(payload, dict) or not payload:
            raise MappingError("mapping file must contain a non-empty YAML mapping")

        normalized: dict[str, dict[str, Any]] = {}
        valid_operations = {"key_transport", "signature", "key_agreement"}
        for key, value in payload.items():
            if not isinstance(key, str) or not isinstance(value, dict):
                raise MappingError("each mapping must have a string key and an object value")

            category = value.get("category")
            operation = value.get("operation")
            replacement = value.get("replacement")
            notes = value.get("notes", "")
            if not all(
                isinstance(item, str) and item.strip()
                for item in (category, operation, replacement)
            ):
                raise MappingError(
                    f"mapping {key!r} requires non-empty category, operation, and replacement"
                )
            if operation not in valid_operations:
                raise MappingError(
                    f"mapping {key!r} operation must be one of {sorted(valid_operations)}"
                )
            if not isinstance(notes, str):
                raise MappingError(f"mapping {key!r} notes must be a string")

            protocol_considerations = cls._string_list(
                value.get("protocol_considerations"), "protocol_considerations", key
            )
            compatibility_checks = cls._string_list(
                value.get("compatibility_checks"), "compatibility_checks", key
            )
            normalized[key.upper()] = {
                "category": category,
                "operation": operation,
                "replacement": replacement,
                "notes": notes,
                "protocol_considerations": protocol_considerations,
                "compatibility_checks": compatibility_checks,
            }
        return cls(normalized)

    def _mapping_key(self, finding: Finding) -> str:
        # Detectors assign the cryptographic role explicitly. Do not infer
        # signatures from method-name substrings in snippets.
        return finding.primitive.upper()

    def map_finding(self, finding: Finding) -> Recommendation:
        key = self._mapping_key(finding)
        mapping = self._mappings.get(key)
        if mapping is None:
            raise MappingError(f"no migration mapping for {key} ({finding.file}:{finding.line})")
        return Recommendation(
            mapping_key=key,
            source_primitive=finding.primitive,
            category=mapping["category"],
            operation=mapping["operation"],
            replacement=mapping["replacement"],
            notes=mapping["notes"],
            protocol_considerations=mapping["protocol_considerations"],
            compatibility_checks=mapping["compatibility_checks"],
            confidence=finding.confidence,
            file=finding.file,
            line=finding.line,
            snippet=finding.snippet,
        )

    def map_findings(self, findings: list[Finding]) -> list[Recommendation]:
        return [self.map_finding(finding) for finding in findings]
