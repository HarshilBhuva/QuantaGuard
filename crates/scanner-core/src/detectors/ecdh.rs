use crate::finding::Finding;

// TODO: mirror rsa.rs structure.
// Markers: EphemeralSecret::random, PublicKey::from, diffie_hellman(), x25519_dalek, p256::ecdh
pub fn scan_rust_source(_file: &str, _source: &str) -> anyhow::Result<Vec<Finding>> {
    Ok(Vec::new())
}
