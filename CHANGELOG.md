# Changelog

All notable changes to QuantaGuard are documented here.

## [0.1.0] - 2026-12-13

### Added
- Binding-aware Rust detection for RSA key transport, RSA signatures, ECDH, and ECDSA operations.
- Tree-sitter-based Python detection for RSA, ECDH/X25519, and ECDSA APIs, with import-aware and function-scoped context.
- Tree-sitter-based C/OpenSSL detection with source-ordered EVP context tracking, cross-file helper summaries, conservative control-flow joins, local function-pointer resolution, and bounded single-level pointer alias handling.
- A primitive mapping catalog for ML-KEM-768, ML-DSA-65, and hybrid X25519 + ML-KEM-768 migration candidates.
- Markdown migration reports and review-only advisory patch generation.
- Reproducible primitive benchmarks for RSA-2048, P-256, ML-KEM-768, and ML-DSA-65.
- CI coverage for Rust formatting, workspace checks, tests, builds, Clippy, PQC smoke tests, Python formatting/lint/tests, and pinned real-repository validation.

### Validation
- Rust workspace tests: 50 passed.
- Python tests: 11 passed.
- Rust Clippy with warnings denied: clean.
- Rust formatting checks: clean.
- Python Ruff formatting and lint checks: clean.
- PQC benchmark smoke run: completed using the real liboqs-backed implementation; reported ML-KEM-768 and ML-DSA-65 public-key/signature/ciphertext sizes match the corresponding FIPS 203 and FIPS 204 parameter-set sizes.
- Pinned RustCrypto real-repository scan: 91 findings reproduced across the three configured upstream snapshots (16 ECDH, 23 ECDSA, 14 RSA key-transport, and 38 RSA-signature findings); all 91 findings received advisory annotations in the generated patch.

### Notes
- Findings are static-analysis candidates and require human review in their protocol and deployment context.
- Generated patches are advisory only; they do not automatically rewrite cryptographic operations.
- C analysis is intentionally conservative. Pointer-to-pointer mutation, pointer arithmetic, escaped/opaque heap aliases, and dynamically resolved function-pointer targets are not inferred.
- The benchmark results are primitive-level measurements, not end-to-end TLS or application performance claims.
