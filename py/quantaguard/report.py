"""Render Markdown reports from mapped scanner findings."""

from __future__ import annotations

from collections import Counter

from .mapper import Recommendation


class MarkdownReport:
    """Build a Markdown migration report without losing per-finding context."""

    @staticmethod
    def render(recommendations: list[Recommendation]) -> str:
        counts = Counter(item.mapping_key for item in recommendations)
        lines = [
            "# QuantaGuard PQC Migration Report",
            "",
            f"**Findings:** {len(recommendations)}",
            "",
            "## Summary",
            "",
            "| Classical primitive | Findings | Candidate replacement |",
            "|---|---:|---|",
        ]
        for key in sorted(counts):
            match = next(item for item in recommendations if item.mapping_key == key)
            lines.append(f"| {key} | {counts[key]} | {match.replacement} |")
        lines.extend(["", "## Findings", ""])
        if not recommendations:
            lines.append("No classical cryptographic primitives were reported.")
        for item in recommendations:
            snippet = item.snippet.replace(chr(96), chr(96) * 2)
            lines.extend(
                [
                    f"### {item.mapping_key} — {item.file}:{item.line}",
                    "",
                    f"- **Confidence:** {item.confidence}",
                    f"- **Category:** {item.category}",
                    f"- **Candidate replacement:** {item.replacement}",
                    f"- **Detected expression:** {chr(96)}{snippet}{chr(96)}",
                    f"- **Migration guidance:** {item.notes}",
                    "",
                ]
            )
        lines.extend(
            [
                "## Important limitations",
                "",
                "- Recommendations are candidate migration paths, not proof of protocol compatibility.",
                "- RSA key transport maps to ML-KEM; RSA signatures map to ML-DSA.",
                "- ECDH migration recommends hybrid X25519 + ML-KEM during transition.",
                "- Generated source patches are review annotations only; they do not replace cryptographic code.",
                "",
            ]
        )
        return "\n".join(lines)
