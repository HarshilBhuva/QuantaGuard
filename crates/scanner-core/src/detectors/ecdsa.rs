use crate::finding::Finding;

// TODO: mirror rsa.rs structure.
// Markers: SigningKey::sign, VerifyingKey::verify, p256::ecdsa, k256::ecdsa
pub fn scan_rust_source(_file: &str, _source: &str) -> anyhow::Result<Vec<Finding>> {
    Ok(Vec::new())
}
