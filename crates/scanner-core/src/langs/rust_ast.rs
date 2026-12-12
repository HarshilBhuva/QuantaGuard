use crate::detectors::{ecdh, ecdsa, rsa};
use crate::finding::Finding;

pub fn scan_file(file: &str, source: &str) -> anyhow::Result<Vec<Finding>> {
    let mut findings = Vec::new();
    findings.extend(rsa::scan_rust_source(file, source)?);
    findings.extend(ecdh::scan_rust_source(file, source)?);
    findings.extend(ecdsa::scan_rust_source(file, source)?);
    Ok(findings)
}
