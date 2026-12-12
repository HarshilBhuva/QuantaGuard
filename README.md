# QuantaGuard

**Discover. Assess. Migrate. Verify.**

QuantaGuard is a cryptographic migration toolkit for identifying classical
cryptography in source code, mapping findings to post-quantum alternatives,
and preparing reviewable migration guidance.

## Current implementation

| Component | Status | Capability |
|---|---|---|
| Rust RSA detector | Implemented | Tracks key bindings and classifies method calls |
| Rust ECDH detector | Implemented | Tracks secret bindings and detects Diffie-Hellman exchanges |
| Rust ECDSA detector | Implemented | Tracks signing/verifying keys and their operations |
| Python migration mapper | Implemented | Maps findings through the YAML primitive catalog |
| Python report renderer | Implemented | Produces per-finding Markdown migration reports |
| Python patch generator | Implemented | Produces review-only unified diffs with advisory annotations |
| Python/C source detectors | Not implemented | Tree-sitter dependencies are present; detector logic remains future work |
| PQC benchmark harness | Not implemented | Requires liboqs integration and real benchmark validation |

## Architecture

1. **Discovery:** Rust scanner walks source trees and emits normalized JSON findings.
2. **Assessment:** Python validates findings and maps classical primitives to candidate PQC replacements.
3. **Migration planning:** Markdown reports and advisory unified patches provide review context.
4. **Verification:** CI checks formatting, compilation, tests, and linting. Benchmark validation is a planned phase.

## PQC migration catalog

| Classical use | Candidate replacement | Migration note |
|---|---|---|
| RSA key transport / encryption | ML-KEM-768 | Use encapsulation/decapsulation; validate protocol and key handling |
| RSA signatures | ML-DSA-65 | Validate signature format and interoperability |
| ECDH | X25519 + ML-KEM-768 | Prefer a hybrid transition design |
| ECDSA | ML-DSA-65 | Validate signature protocol and encoding |

The mapping catalog lives in `mappings/primitive_map.yaml`.

## Build and scan

Requires a stable Rust toolchain.

~~~sh
cargo build --workspace --locked
cargo run --bin quantaguard -- scan fixtures/rust_sample --out findings.json
~~~

## Generate migration guidance

Requires Python 3.11 or newer.

~~~sh
python -m pip install -e "./py"
quantaguard report --findings findings.json --mapping mappings/primitive_map.yaml --output migration-report.md
quantaguard patch --findings findings.json --mapping mappings/primitive_map.yaml --source-root . --output migration-advisory.patch
~~~

Generated patches add comments for human review. They do **not** replace cryptographic
operations automatically. A scanner finding alone does not establish protocol
semantics, key lifecycle, wire format, or compatibility constraints.

## Validation

GitHub Actions runs:

- Rust formatting, workspace checks, tests, build, and Clippy.
- Python formatting, Ruff lint, and pytest.

## Roadmap

1. **Complete:** binding-aware Rust RSA detection.
2. **Complete:** binding-aware Rust ECDH and ECDSA detection.
3. **Complete:** Python migration mapping, Markdown reporting, and advisory patch generation.
4. **Next:** integrate liboqs and implement reproducible classical-versus-PQC benchmarks for ML-KEM-768 and ML-DSA-65.
5. **Then:** validate the complete pipeline against real repositories and publish an evidence-backed migration report.

Python and C source detection remain planned follow-up work; they are not currently advertised as implemented.
