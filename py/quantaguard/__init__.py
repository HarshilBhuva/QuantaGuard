"""Python support for QuantaGuard migration analysis."""

from .mapper import MigrationMapper, Recommendation
from .models import Finding, load_findings
from .patchgen import PatchGenerator
from .report import MarkdownReport

__all__ = [
    "Finding",
    "MarkdownReport",
    "MigrationMapper",
    "PatchGenerator",
    "Recommendation",
    "load_findings",
]
