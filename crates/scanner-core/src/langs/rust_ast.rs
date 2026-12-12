use crate::detectors::{ecdh, ecdsa, rsa};
use crate::finding::Finding;

pub fn scan_file(file: &str, source: &str) -> anyhow::Result<Vec<Finding>> {
    let mut findings = Vec::new();
    findings.extend(rsa::scan_rust_source(file, source)?);
    findings.extend(ecdh::scan_rust_source(file, source)?);
    findings.extend(ecdsa::scan_rust_source(file, source)?);
    Ok(findings)
}


#[cfg(test)]
mod tests {
    use super::scan_file;

    #[test]
    fn accepts_unsafe_attributes_from_edition_2024_sources() {
        let source = r#"
            #[unsafe(no_mangle)]
            pub fn exported_symbol() {}
        "#;

        assert!(scan_file("modern.rs", source).unwrap().is_empty());
    }
}
