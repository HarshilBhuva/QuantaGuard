from __future__ import annotations

import json
from pathlib import Path

import pytest

from quantaguard.mapper import MappingError, MigrationMapper
from quantaguard.models import Finding, FindingFormatError, load_findings
from quantaguard.patchgen import PatchGenerationError, PatchGenerator
from quantaguard.report import MarkdownReport

ROOT = Path(__file__).resolve().parents[2]
MAPPING = ROOT / "mappings" / "primitive_map.yaml"


def make_finding(
    primitive: str = "RSA",
    snippet: str = "public_key.encrypt(..)",
    file: str = "sample.rs",
    line: int = 2,
) -> Finding:
    return Finding(
        file=file,
        line=line,
        language="rust",
        primitive=primitive,
        snippet=snippet,
        confidence="MEDIUM",
        detector=primitive.lower(),
    )


@pytest.fixture()
def mapper() -> MigrationMapper:
    return MigrationMapper.from_yaml(MAPPING)


def test_rsa_key_transport_maps_to_ml_kem(mapper: MigrationMapper) -> None:
    result = mapper.map_finding(make_finding(snippet="public_key.encrypt(..)"))
    assert result.mapping_key == "RSA"
    assert result.category == "KEM"
    assert result.operation == "key_transport"
    assert result.replacement == "ML-KEM-768"
    assert result.protocol_considerations
    assert result.compatibility_checks


def test_rsa_signatures_map_to_ml_dsa(mapper: MigrationMapper) -> None:
    result = mapper.map_finding(make_finding(primitive="RSA-SIGN", snippet="signing_key.sign(..)"))
    assert result.mapping_key == "RSA-SIGN"
    assert result.category == "SIG"
    assert result.replacement == "ML-DSA-65"


def test_snippet_text_does_not_override_explicit_rsa_primitive(
    mapper: MigrationMapper,
) -> None:
    result = mapper.map_finding(make_finding(primitive="RSA", snippet="private_key.sign(..)"))
    assert result.mapping_key == "RSA"
    assert result.replacement == "ML-KEM-768"


def test_ecdh_recommends_hybrid_migration(mapper: MigrationMapper) -> None:
    result = mapper.map_finding(
        make_finding(primitive="ECDH", snippet="alice_secret.diffie_hellman(..)")
    )
    assert result.operation == "key_agreement"
    assert result.replacement == "Hybrid X25519 + ML-KEM-768"
    assert any("standardized hybrid" in note for note in result.protocol_considerations)


def test_mapping_requires_protocol_and_compatibility_guidance(tmp_path: Path) -> None:
    path = tmp_path / "mapping.yaml"
    path.write_text(
        """
RSA:
  category: KEM
  operation: key_transport
  replacement: ML-KEM-768
  notes: RSA key transport
  protocol_considerations: []
  compatibility_checks: []
""",
        encoding="utf-8",
    )
    with pytest.raises(MappingError, match="protocol_considerations"):
        MigrationMapper.from_yaml(path)


def test_unknown_primitive_fails_closed(mapper: MigrationMapper) -> None:
    with pytest.raises(MappingError, match="no migration mapping"):
        mapper.map_finding(make_finding(primitive="UNKNOWN"))


def test_findings_json_is_schema_validated(tmp_path: Path) -> None:
    path = tmp_path / "findings.json"
    path.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "file": "sample.rs",
                        "line": 2,
                        "language": "rust",
                        "primitive": "RSA",
                        "snippet": "key.encrypt(..)",
                        "confidence": "MEDIUM",
                        "detector": "rsa",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert len(load_findings(path)) == 1
    path.write_text('{"findings":[{"file":"sample.rs","line":0}]}', encoding="utf-8")
    with pytest.raises(FindingFormatError):
        load_findings(path)


def test_patch_is_unified_review_annotation_and_does_not_edit_source(
    tmp_path: Path, mapper: MigrationMapper
) -> None:
    source_root = tmp_path / "source"
    source_root.mkdir()
    source = source_root / "sample.rs"
    original = "fn main() {\n    key.encrypt(data);\n}\n"
    source.write_text(original, encoding="utf-8")
    patch = PatchGenerator(mapper).generate([make_finding()], source_root)
    assert "--- a/sample.rs" in patch
    assert "+++ b/sample.rs" in patch
    assert "+    // QuantaGuard migration review required." in patch
    assert "ML-KEM-768" in patch
    assert "key.encrypt(data);" in patch
    assert source.read_text(encoding="utf-8") == original


def test_patch_rejects_path_traversal(tmp_path: Path, mapper: MigrationMapper) -> None:
    with pytest.raises(PatchGenerationError, match="escapes source root"):
        PatchGenerator(mapper).generate([make_finding(file="../outside.rs")], tmp_path)


def test_patch_rejects_invalid_line_number(tmp_path: Path, mapper: MigrationMapper) -> None:
    source_root = tmp_path / "source"
    source_root.mkdir()
    (source_root / "sample.rs").write_text("fn main() {}\n", encoding="utf-8")
    with pytest.raises(PatchGenerationError, match="outside"):
        PatchGenerator(mapper).generate([make_finding(file="sample.rs", line=5)], source_root)


def test_markdown_report_distinguishes_rsa_encryption_and_signatures(
    mapper: MigrationMapper,
) -> None:
    recommendations = mapper.map_findings(
        [
            make_finding(primitive="RSA", snippet="key.encrypt(..)"),
            make_finding(primitive="RSA-SIGN", snippet="key.sign(..)"),
        ]
    )
    report = MarkdownReport.render(recommendations)
    assert "| RSA | key_transport | 1 | ML-KEM-768 |" in report
    assert "| RSA-SIGN | signature | 1 | ML-DSA-65 |" in report
    assert "Protocol considerations" in report
    assert "Compatibility checks" in report
    assert "scanner does not infer the enclosing protocol" in report
    assert "review annotations only" in report
