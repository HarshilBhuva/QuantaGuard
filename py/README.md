# QuantaGuard Python migration pipeline

The Python package maps Rust scanner findings to the PQC migration catalog,
emits a Markdown report, and generates review-only advisory patches.

It intentionally does not replace cryptographic operations automatically.
A scanner finding does not establish protocol context, key ownership, wire
format, or compatibility requirements; an automatic API substitution would
be unsafe.

## Install

From this directory:

~~~sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
~~~

## Generate a report

From the repository root, after saving Rust scanner output to findings.json:

~~~sh
python -m pip install -e ./py
quantaguard report --findings findings.json --mapping mappings/primitive_map.yaml --output migration-report.md
~~~

## Generate a review patch

~~~sh
quantaguard patch --findings findings.json --mapping mappings/primitive_map.yaml --source-root . --output migration-advisory.patch
~~~

The patch inserts comments adjacent to findings. It does not modify source
files, apply a PQC conversion, or claim that the suggested replacement is
protocol-compatible. Review the report and patch before planning an actual
migration.

## RSA mapping

RSA encryption/key transport maps to ML-KEM-768. RSA signing and verification
calls map to ML-DSA-65. ECDH maps to hybrid X25519 + ML-KEM-768 during transition.
