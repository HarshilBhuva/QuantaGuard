"""Command-line entry point for QuantaGuard's Python migration pipeline."""

from __future__ import annotations

import argparse
from pathlib import Path

from .mapper import MigrationMapper
from .models import load_findings
from .patchgen import PatchGenerator
from .report import MarkdownReport


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="quantaguard", description="PQC migration review tools")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("patch", "report"):
        subparser = commands.add_parser(command)
        subparser.add_argument("--findings", type=Path, required=True)
        subparser.add_argument("--mapping", type=Path, required=True)
        subparser.add_argument("--output", type=Path, required=True)
        if command == "patch":
            subparser.add_argument("--source-root", type=Path, required=True)
    return parser


def main() -> int:
    args = _parser().parse_args()
    findings = load_findings(args.findings)
    mapper = MigrationMapper.from_yaml(args.mapping)
    recommendations = mapper.map_findings(findings)
    if args.command == "patch":
        output = PatchGenerator(mapper).generate(findings, args.source_root)
    else:
        output = MarkdownReport.render(recommendations)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(output, encoding="utf-8")
    print(f"Wrote {args.command} output to {args.output}")
    return 0
