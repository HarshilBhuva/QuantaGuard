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
| Python source detector | Implemented | Tree-sitter AST detection with import-aware, function-scoped context for RSA, ECDH/X25519, and ECDSA APIs |
| C source detector | Implemented | Tree-sitter AST detection with source-ordered local and struct-member context bindings, single-level address/dereference aliases, cross-file helper-return and multi-hop parameter summaries, conservative control-flow joins, and statically resolved local function pointers for RSA, ECDH, and ECDSA |
| PQC benchmark harness | Implemented | Reproducible RSA-2048, P-256, ML-KEM-768, and ML-DSA-65 primitive benchmarks |

## Architecture

1. **Discovery:** Rust scanner parses Rust, Python, and C source trees and emits normalized JSON findings.
2. **Assessment:** Python validates findings and maps classical primitives to candidate PQC replacements.
3. **Migration planning:** Markdown reports and advisory unified patches provide review context.
4. **Verification:** CI checks formatting, compilation, tests, linting, liboqs runtime smoke tests, and pinned real-repository scans.

## PQC migration catalog

| Classical use | Candidate replacement | Migration note |
|---|---|---|
| RSA key transport / encryption | ML-KEM-768 | Replace encryption with KEM encapsulation/decapsulation; validate framing and peer support |
| RSA signatures | ML-DSA-65 | Update signature negotiation, certificate formats, and verifier support |
| ECDH | X25519 + ML-KEM-768 | Use a standardized hybrid group/combiner with downgrade protection |
| ECDSA | ML-DSA-65 | Update signature identifiers, certificate chains, and message-size handling |

The mapping catalog lives in `mappings/primitive_map.yaml`. Reports include per-primitive protocol considerations and compatibility checks. These are generic guidance based on the detected operation; QuantaGuard does not yet infer the enclosing protocol.

## Build and scan

Requires **Rust 1.85 or newer** (both `rustc` and `cargo`) and Python 3.11 or newer for the migration-reporting tools. Rust 1.85 is the minimum because the locked dependency graph includes crates using the Rust 2024 edition, which became stable in Rust 1.85. The Rust CI workflow installs the current stable toolchain; older system-pinned toolchains may fail before project compilation.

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
- Rust real-repository validation against pinned RustCrypto RSA, elliptic-curves, and X25519 sources.
- Python real-repository validation against pinned pyca/cryptography and PyCryptodome sources.
- C/OpenSSL real-repository validation against a pinned OpenSSL source snapshot.
- Generated evidence bundles containing scanner findings, Markdown migration reports, and review-only unified patches.

## Real-repository validation

The Phase 5 workflow scans reproducible upstream snapshots:

| Repository | Pinned commit |
|---|---|
| RustCrypto/RSA | `39130d8e7421dba1b2a95a59a6b69d97baed7e28` |
| RustCrypto/elliptic-curves | `42d76c29f2663c334b344ed75310259d09223a96` |
| dalek-cryptography/x25519-dalek | `2ddda07333e5028698d8618428c783264ae38b40` |

The operation-aware run produced **91 findings**: 16 ECDH, 23 ECDSA, 14 RSA key-transport, and 38 RSA-signature findings. RSA signatures are now emitted explicitly by the Rust detector rather than inferred from snippet text. The workflow retains `findings.json`, `migration-report.md`, and `migration-advisory.patch` as a 30-day artifact. These are static source-analysis findings and review annotations, not proof that any particular protocol can be migrated without compatibility work.

## Python real-repository validation

The Phase 6 workflow scans reproducible upstream snapshots:

| Repository | Pinned commit |
|---|---|
| pyca/cryptography | `a7e4d927512ac0a6b3a856d1b4263540b9e74eeb` |
| Legrandin/pycryptodome | `e7da596859057e7e13b645c97c1506988c91f6f7` |

The function-scoped run produced **343 findings**: 78 ECDH, 55 ECDSA, 125 RSA key-generation/encryption, and 85 RSA-signature findings. The scanner now scopes import-derived crypto context to each function/class body to reduce unrelated `.exchange()` matches. The workflow retains `findings.json`, `migration-report.md`, and `migration-advisory.patch` as a 30-day artifact. Findings include upstream tests and examples and must be reviewed in their protocol context.

## C/OpenSSL real-repository validation

The Phase 7 workflow scans the `demos/` and `test/` trees from this pinned upstream snapshot:

| Repository | Pinned commit |
|---|---|
| openssl/openssl | `170c90a991587f28dbe518709c9bd57876647099` |

The data-flow run produced **74 findings**: 30 RSA key/key-transport, 8 RSA-signature, 23 ECDH, and 13 ECDSA findings. The scanner tracks local `EVP_PKEY_CTX` variables and simple aliases, distinguishes EC from finite-field DH, and no longer reports context construction alone as a cryptographic operation. The workflow retains `findings.json`, `migration-report.md`, and `migration-advisory.patch` as a 30-day artifact. The scan includes upstream tests and demos; findings still require human review.

## Roadmap

1. **Complete:** binding-aware Rust RSA detection, including current RSA 0.10 key-generation and signature APIs.
2. **Complete:** binding-aware Rust ECDH and ECDSA detection, with regression coverage against Schnorr and EdDSA false positives.
3. **Complete:** Python migration mapping, Markdown reporting, and advisory patch generation.
4. **Complete:** reproducible classical-versus-PQC benchmarks for RSA-2048, P-256, ML-KEM-768, and ML-DSA-65.
5. **Complete:** end-to-end Rust validation against pinned RustCrypto and X25519 repositories.
6. **Complete:** Tree-sitter Python detection for RSA, ECDH/X25519, and ECDSA APIs, validated against pinned real repositories.
7. **Complete:** Tree-sitter C detection for OpenSSL RSA, ECDH, and ECDSA APIs, validated against pinned OpenSSL demos and tests.
8. **Complete:** explicit RSA key-transport versus RSA-signature classification, with mapper decisions based on detector primitives rather than snippet text.
9. **Complete:** import-aware, function-scoped Python context with regression tests for unrelated signing and exchange methods.
10. **Complete:** intra-procedural OpenSSL EVP key-family tracking through local `EVP_PKEY_CTX` variables and simple aliases, with finite-field DH exclusion.
11. **Complete:** per-primitive protocol considerations and compatibility gates for KEM, signature, and hybrid key-agreement migrations.
12. **Complete (conservative supported scope):** interprocedural C/OpenSSL alias/type-flow analysis. Implemented: same-file and cross-file helper-return summaries, transitive wrapper chains, multi-hop helper-parameter operation propagation, source-ordered local and direct struct-member EVP context assignments, helper-local pointer aliases and reassignment invalidation, single-level address-of/dereference context resolution, parameterized EVP constructor selectors, conservative alias joins across `if`, `switch`, ternary, and loop control flow, and statically resolved local function-pointer calls. Deliberate limits: writes through pointer-to-pointer parameters, pointer arithmetic, escaped/opaque heap aliases, and dynamically resolved function-pointer targets are not inferred; unknown flows remain unclassified rather than guessed.
