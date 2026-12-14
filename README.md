# QuantaGuard

**Discover. Assess. Migrate. Verify.**

QuantaGuard is a post-quantum cryptography (PQC) migration toolkit. It statically scans source trees to identify classical public-key cryptography, maps each finding to NIST-standardized post-quantum replacements, generates reviewable migration reports and advisory patches, and provides reproducible classical-versus-PQC primitive benchmarks.

---

## Architecture

![QuantaGuard Pipeline Architecture](docs/architecture.svg)

QuantaGuard separates cryptographic discovery from migration planning in a four-stage pipeline:

1. **Discovery (`scanner-core` / `quantaguard scan`):** A Rust-based static analyzer parses Rust, Python, and C source trees and emits normalized JSON findings.
2. **Assessment (`quantaguard.mapper`):** Findings are validated and mapped against [`mappings/primitive_map.yaml`](mappings/primitive_map.yaml) to identify candidate post-quantum or hybrid replacements.
3. **Migration Guidance (`quantaguard report` & `quantaguard patch`):** Generates per-finding Markdown migration reports with protocol/compatibility checks and review-only unified diff patches.
4. **Benchmarking (`pqc-bench`):** Runs local microbenchmarks comparing classical primitives (`RSA-2048`, `P-256`) with post-quantum primitives (`ML-KEM-768`, `ML-DSA-65`) for latency and artifact sizes.

> [!NOTE]
> Generated patches add advisory annotations for human review—they do **not** automatically rewrite cryptographic operations. A static finding alone does not establish protocol semantics, key lifecycle, wire format, or peer compatibility constraints.

---

## Supported Languages & Primitives

| Language | Analysis Approach | Detected Primitives |
|---|---|---|
| **Rust** | Binding-aware AST analysis | RSA (key generation, key transport/encryption, signatures), ECDH, ECDSA |
| **Python** | Tree-sitter AST with import-aware, function-scoped context | RSA, ECDH / X25519, ECDSA |
| **C (OpenSSL)** | Tree-sitter AST with conservative `EVP` data-flow & alias tracking | OpenSSL `EVP` RSA, ECDH, ECDSA (excluding finite-field DH) |

---

## PQC Migration Catalog

Default mappings are defined in [`mappings/primitive_map.yaml`](mappings/primitive_map.yaml):

| Classical Use | Candidate Replacement | Migration Note |
|---|---|---|
| RSA key transport / encryption | **ML-KEM-768** | Replace encryption with explicit KEM encapsulation/decapsulation; validate framing and peer support. |
| RSA signatures | **ML-DSA-65** | Update signature negotiation, certificate formats, and verifier support for larger keys/signatures. |
| ECDH | **Hybrid X25519 + ML-KEM-768** | Use a standardized hybrid group/combiner with transcript binding and downgrade protection. |
| ECDSA | **ML-DSA-65** | Update signature identifiers, certificate chains, and message-size handling. |

---

## Quick Start

### Prerequisites

- **Rust 1.85+** (`rustc` and `cargo`)
- **Python 3.11+**

### 1. Build and Scan

```sh
cargo build --workspace --locked
cargo run --bin quantaguard -- scan fixtures/rust_sample --out findings.json
```

### 2. Generate Migration Guidance

Install the Python CLI package and generate a Markdown report and advisory patch:

```sh
python -m pip install -e "./py"
quantaguard report --findings findings.json --mapping mappings/primitive_map.yaml --output migration-report.md
quantaguard patch --findings findings.json --mapping mappings/primitive_map.yaml --source-root . --output migration-advisory.patch
```

### 3. Run PQC Microbenchmarks

Compare local classical and post-quantum primitive timings and artifact sizes:

```sh
cargo run --bin pqc-bench
```

---

## Project Layout

```text
├── crates/
│   ├── cli/           # `quantaguard` Rust CLI (`scan`)
│   ├── scanner-core/  # Multi-language static analysis engine (Rust, Python, C)
│   └── pqc-bench/     # Classical vs. PQC primitive microbenchmark harness
├── mappings/
│   └── primitive_map.yaml  # Classical-to-PQC mapping catalog
├── py/
│   └── quantaguard/   # Python mapper, Markdown report renderer, and advisory patch generator
└── fixtures/          # Sample source trees for scanning
```
