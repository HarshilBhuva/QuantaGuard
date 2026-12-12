"""Typed input models shared by the Python migration pipeline."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class FindingFormatError(ValueError):
    """Raised when scanner output does not match the expected schema."""


@dataclass(frozen=True, slots=True)
class Finding:
    file: str
    line: int
    language: str
    primitive: str
    snippet: str
    confidence: str
    detector: str

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "Finding":
        required = ("file", "line", "language", "primitive", "snippet", "confidence", "detector")
        missing = [key for key in required if key not in payload]
        if missing:
            raise FindingFormatError(f"finding is missing required field(s): {', '.join(missing)}")
        if (
            not isinstance(payload["line"], int)
            or isinstance(payload["line"], bool)
            or payload["line"] < 1
        ):
            raise FindingFormatError("finding.line must be a positive integer")
        for key in ("file", "language", "primitive", "snippet", "confidence", "detector"):
            if not isinstance(payload[key], str) or not payload[key].strip():
                raise FindingFormatError(f"finding.{key} must be a non-empty string")
        return cls(
            file=payload["file"],
            line=payload["line"],
            language=payload["language"].lower(),
            primitive=payload["primitive"].upper(),
            snippet=payload["snippet"],
            confidence=payload["confidence"].upper(),
            detector=payload["detector"].lower(),
        )


def load_findings(path: Path) -> list[Finding]:
    """Load the Rust scanner's findings JSON output."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise FindingFormatError(f"cannot read findings JSON from {path}: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("findings"), list):
        raise FindingFormatError("findings JSON must be an object containing a 'findings' array")
    findings: list[Finding] = []
    for index, item in enumerate(payload["findings"]):
        if not isinstance(item, dict):
            raise FindingFormatError(f"findings[{index}] must be an object")
        try:
            findings.append(Finding.from_dict(item))
        except FindingFormatError as exc:
            raise FindingFormatError(f"findings[{index}]: {exc}") from exc
    return findings
