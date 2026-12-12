use crate::finding::Finding;

// TODO: tree-sitter-c query for OpenSSL calls:
//   RSA_generate_key_ex, EC_KEY_new, ECDH_compute_key, ECDSA_sign/verify, EVP_PKEY_CTX with RSA/EC
pub fn scan_file(_file: &str, _source: &str) -> anyhow::Result<Vec<Finding>> {
    Ok(Vec::new())
}
