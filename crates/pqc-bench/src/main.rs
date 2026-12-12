fn main() {
    // TODO: requires liboqs installed on the host (apt/brew or build from source).
    // Once available, uncomment `oqs` in Cargo.toml and implement:
    //   classical.rs -> RSA-2048 / ECDH-P256 keygen+op timing via `rsa`/`p256` crates
    //   pqc.rs       -> ML-KEM-768 / ML-DSA-65 timing via `oqs` crate
    // Compare via criterion benches, report handshake byte sizes side by side.
    println!("pqc-bench: not yet wired to liboqs — see TODO in main.rs");
}
