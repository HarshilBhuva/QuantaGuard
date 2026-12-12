"""Generate review-only unified diffs from scanner findings."""

from __future__ import annotations

import difflib
from collections import defaultdict
from pathlib import Path
from typing import ClassVar

from jinja2 import Environment, PackageLoader, StrictUndefined

from .mapper import MigrationMapper, Recommendation
from .models import Finding


class PatchGenerationError(ValueError):
    """Raised when a finding cannot safely be represented as a source annotation."""


class PatchGenerator:
    """Create unified diffs containing explicit, non-executable migration annotations."""

    _COMMENT_PREFIX: ClassVar[dict[str, str]] = {"rust": "//", "python": "#", "c": "//"}

    def __init__(self, mapper: MigrationMapper) -> None:
        self._mapper = mapper
        self._templates = Environment(
            loader=PackageLoader("quantaguard", "templates"),
            autoescape=False,
            undefined=StrictUndefined,
            trim_blocks=True,
            lstrip_blocks=True,
        )

    @staticmethod
    def _resolve_source(root: Path, file_name: str) -> Path:
        resolved_root = root.resolve()
        candidate = Path(file_name)
        resolved = (candidate if candidate.is_absolute() else resolved_root / candidate).resolve()
        if not resolved.is_relative_to(resolved_root):
            raise PatchGenerationError(f"finding path escapes source root: {file_name}")
        if not resolved.is_file():
            raise PatchGenerationError(f"source file does not exist: {file_name}")
        return resolved

    @staticmethod
    def _language_for_file(path: Path) -> str:
        return {".rs": "rust", ".py": "python", ".c": "c", ".h": "c"}.get(path.suffix.lower(), "")

    def _render_annotation(
        self, recommendation: Recommendation, source_line: str, language: str
    ) -> list[str]:
        prefix = self._COMMENT_PREFIX.get(language)
        if prefix is None:
            raise PatchGenerationError(
                f"unsupported language for {recommendation.file}:{recommendation.line}"
            )
        indent = source_line[: len(source_line) - len(source_line.lstrip())]
        template = self._templates.get_template("advisory_comment.j2")
        rendered = template.render(
            indent=indent,
            comment_prefix=prefix,
            recommendation=recommendation,
        )
        return rendered.rstrip("\n").splitlines()

    def generate(self, findings: list[Finding], source_root: Path) -> str:
        grouped: dict[Path, dict[int, list[Recommendation]]] = defaultdict(
            lambda: defaultdict(list)
        )
        display_names: dict[Path, str] = {}
        for finding in findings:
            source_path = self._resolve_source(source_root, finding.file)
            recommendation = self._mapper.map_finding(finding)
            source_lines = source_path.read_text(encoding="utf-8").splitlines()
            if finding.line > len(source_lines):
                raise PatchGenerationError(
                    f"line {finding.line} is outside {finding.file} ({len(source_lines)} lines)"
                )
            grouped[source_path][finding.line].append(recommendation)
            display_names[source_path] = source_path.relative_to(source_root.resolve()).as_posix()

        patches: list[str] = []
        for source_path, edits in sorted(grouped.items(), key=lambda item: str(item[0])):
            original = source_path.read_text(encoding="utf-8").splitlines()
            updated: list[str] = []
            language = self._language_for_file(source_path)
            for line_number, source_line in enumerate(original, start=1):
                for recommendation in edits.get(line_number, []):
                    updated.extend(self._render_annotation(recommendation, source_line, language))
                updated.append(source_line)
            diff = difflib.unified_diff(
                original,
                updated,
                fromfile=f"a/{display_names[source_path]}",
                tofile=f"b/{display_names[source_path]}",
                lineterm="",
            )
            patch = "\n".join(diff)
            if patch:
                patches.append(patch)
        return "\n".join(patches) + ("\n" if patches else "")
