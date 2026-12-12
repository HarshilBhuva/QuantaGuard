use crate::finding::Finding;

// TODO: tree-sitter-python query for:
//   Crypto.PublicKey.RSA.generate / RSA.import_key
//   cryptography.hazmat...rsa.generate_private_key
//   ecdsa.SigningKey, ec.generate_private_key
pub fn scan_file(_file: &str, _source: &str) -> anyhow::Result<Vec<Finding>> {
    Ok(Vec::new())
}
