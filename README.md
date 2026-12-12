# QuantaGuard

PQC migration scanner + patch generator + classical-vs-PQC benchmark harness.

## Status
Scaffold builds and runs end-to-end on a minimal RSA detector (Rust/syn).
Verified under `rustc 1.75.0` / `cargo 1.75.0` (container-installed via apt;
newer `clap`/`syn` releases require edition2024 → pinned to older versions,
see root `Cargo.toml` / `crates/*/Cargo.toml`). **Bump pins if you have a
newer toolchain locally** — no reason to stay on 1.75 outside this sandbox.

## Build & run
```
cargo build --workspace
cargo run --bin quantaguard -- scan fixtures/rust_sample
```

## Known gaps (not yet implemented)
- `detectors/rsa.rs` method-call heuristic only matches when the *variable
  name* contains "rsa" (e.g. `rsa_key.encrypt()`). Misses `pub_key.encrypt()`,
  `priv_key.decrypt()` — i.e. the fixture's own naming. Needs type-aware
  matching (track `let` bindings back to their constructor call) instead of
  a receiver-name substring check.
- `detectors/ecdh.rs`, `detectors/ecdsa.rs` — stubs, no logic yet.
- `langs/python_ts.rs`, `langs/c_ts.rs` — stubs; tree-sitter deps are wired
  in Cargo.toml but no queries written.
- `crates/pqc-bench` — stub; needs `liboqs` installed on the host and the
  `oqs` crate uncommented in its Cargo.toml.
- `py/` (patch generation, report rendering) — directory structure only,
  no code yet.

## Next steps, in priority order
1. Fix the RSA method-call detector (binding-aware, not name-substring).
2. Port the same detector shape to `ecdh.rs` / `ecdsa.rs`.
3. Write `py/quantaguard/mapper.py` to consume `mappings/primitive_map.yaml`
   and `patchgen.py` to turn `findings.json` into unified diffs via the
   Jinja2 templates.
4. Install `liboqs`, uncomment `oqs` in `pqc-bench`, implement the
   classical-vs-ML-KEM-768/ML-DSA-65 timing comparison.
5. Python tree-sitter detectors once the Rust detector shape is solid
   (same logic, different AST walker).
