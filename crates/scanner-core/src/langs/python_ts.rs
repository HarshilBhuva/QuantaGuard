use crate::finding::{Confidence, Finding, Language};
use std::collections::HashSet;
use tree_sitter::{Node, Parser};

struct PythonContext {
    rsa: bool,
    ecdsa: bool,
    ecdh: bool,
}

impl PythonContext {
    fn from_source(source: &str) -> Self {
        let normalized = compact(source).to_ascii_lowercase();
        Self {
            rsa: (normalized.contains("cryptography.hazmat.primitives.asymmetric")
                && normalized.contains("rsa"))
                || (normalized.contains("crypto.publickey") && normalized.contains("rsa"))
                || normalized.contains("rsa."),
            ecdsa: normalized.contains("ecdsa"),
            ecdh: normalized.contains("ecdh")
                || normalized.contains("x25519")
                || normalized.contains("curve25519"),
        }
    }
}

pub fn scan_file(file: &str, source: &str) -> anyhow::Result<Vec<Finding>> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_python::language())
        .map_err(|error| anyhow::anyhow!("failed to load Python grammar: {error}"))?;

    let tree = parser
        .parse(source, None)
        .ok_or_else(|| anyhow::anyhow!("tree-sitter did not return a Python syntax tree"))?;

    let context = PythonContext::from_source(source);
    let mut findings = Vec::new();
    let mut seen = HashSet::new();
    visit_node(
        tree.root_node(),
        file,
        source,
        &context,
        &mut findings,
        &mut seen,
    );

    Ok(findings)
}

fn visit_node(
    node: Node<'_>,
    file: &str,
    source: &str,
    context: &PythonContext,
    findings: &mut Vec<Finding>,
    seen: &mut HashSet<(usize, String)>,
) {
    if node.kind() == "call" {
        if let Some(function) = node.child_by_field_name("function") {
            let function_name = compact(node_text(function, source)).to_ascii_lowercase();
            let call_text = node_text(node, source).trim();
            let normalized_call = compact(call_text).to_ascii_lowercase();

            if let Some((primitive, confidence)) =
                classify_call(&function_name, &normalized_call, context)
            {
                let line = node.start_position().row + 1;
                let key = (line, primitive.to_string());
                if seen.insert(key) {
                    findings.push(Finding {
                        file: file.to_string(),
                        line,
                        language: Language::Python,
                        primitive: primitive.to_string(),
                        snippet: call_text.to_string(),
                        confidence,
                        detector: "python".to_string(),
                    });
                }
            }
        }
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            visit_node(child, file, source, context, findings, seen);
        }
    }
}

fn classify_call(
    function: &str,
    call: &str,
    context: &PythonContext,
) -> Option<(&'static str, Confidence)> {
    // RSA key generation/import and PyCryptodome OAEP entry points.
    if function.contains("rsa.generate_private_key")
        || function.ends_with("rsa.generate")
        || function.ends_with("rsa.import_key")
        || function.contains("pkcs1_oaep.new")
    {
        return Some(("RSA", Confidence::High));
    }

    // RSA signature APIs. Keep these distinct from RSA key transport so the
    // migration mapper recommends ML-DSA rather than ML-KEM.
    if (function.ends_with(".sign") || function.ends_with(".verify"))
        && context.rsa
        && (call.contains("padding.pss")
            || call.contains("padding.pkcs1v15")
            || call.contains("pkcs1_15")
            || call.contains("pss.new"))
    {
        return Some(("RSA-SIGN", Confidence::Medium));
    }
    if (function.contains("pkcs1_15.new") || function.contains("pss.new")) && context.rsa {
        return Some(("RSA-SIGN", Confidence::High));
    }

    // RSA encryption and decryption are key-transport operations.
    if (function.ends_with(".encrypt") || function.ends_with(".decrypt"))
        && context.rsa
        && (call.contains("padding.oaep")
            || call.contains("padding.pkcs1v15")
            || call.contains("pkcs1_oaep"))
    {
        return Some(("RSA", Confidence::Medium));
    }

    // Explicit ECDSA algorithm selection and the ecdsa Python package.
    if function.ends_with("ec.ecdsa")
        || (context.ecdsa
            && (function.contains("signingkey.generate")
                || function.contains("verifyingkey.from_string")))
    {
        return Some(("ECDSA", Confidence::High));
    }
    if (function.ends_with(".sign") || function.ends_with(".verify"))
        && context.ecdsa
        && (call.contains("ec.ecdsa") || call.contains("signingkey"))
    {
        return Some(("ECDSA", Confidence::Medium));
    }

    // ECDH key exchange. X25519 is included as an ECDH primitive.
    if function.ends_with("ec.ecdh")
        || function.contains("x25519privatekey.generate")
        || function.contains("x25519publickey.from_public_bytes")
    {
        return Some(("ECDH", Confidence::High));
    }
    if function.ends_with(".exchange") && context.ecdh {
        return Some(("ECDH", Confidence::Medium));
    }

    None
}

fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    node.utf8_text(source.as_bytes()).unwrap_or_default()
}

fn compact(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::scan_file;
    use crate::finding::{Confidence, Language};

    #[test]
    fn detects_cryptography_rsa_ecdsa_and_ecdh_apis() {
        let source = r#"
from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec

private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_key = private_key.public_key()
ciphertext = public_key.encrypt(data, padding.OAEP(mgf=mgf, algorithm=algorithm, label=None))
plaintext = private_key.decrypt(ciphertext, padding.OAEP(mgf=mgf, algorithm=algorithm, label=None))
private_key.sign(data, padding.PSS(mgf=mgf, salt_length=salt), algorithm)

ec_private_key = ec.generate_private_key(ec.SECP256R1())
ec_private_key.sign(data, ec.ECDSA(algorithm))
ec_private_key.exchange(ec.ECDH(), peer_public_key)
"#;

        let findings = scan_file("crypto_usage.py", source).unwrap();

        assert!(findings.iter().any(|finding| {
            finding.primitive == "RSA"
                && finding.confidence == Confidence::High
                && finding.snippet.contains("rsa.generate_private_key")
        }));
        assert!(findings.iter().any(|finding| {
            finding.primitive == "RSA" && finding.snippet.contains(".encrypt(")
        }));
        assert!(findings.iter().any(|finding| {
            finding.primitive == "RSA" && finding.snippet.contains(".decrypt(")
        }));
        assert!(findings.iter().any(|finding| {
            finding.primitive == "RSA-SIGN" && finding.snippet.contains(".sign(")
        }));
        assert!(findings.iter().any(|finding| {
            finding.primitive == "ECDSA" && finding.snippet.contains("ec.ECDSA")
        }));
        assert!(findings
            .iter()
            .any(|finding| { finding.primitive == "ECDH" && finding.snippet.contains("ec.ECDH") }));
        assert!(findings
            .iter()
            .all(|finding| finding.language == Language::Python));
    }

    #[test]
    fn detects_pycryptodome_rsa_and_ecdsa_package_apis() {
        let source = r#"
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from ecdsa import SigningKey, NIST256p

key = RSA.generate(2048)
cipher = PKCS1_OAEP.new(key)
cipher.encrypt(message)
signing_key = SigningKey.generate(curve=NIST256p)
signing_key.sign(message)
"#;

        let findings = scan_file("legacy_crypto.py", source).unwrap();
        assert!(findings.iter().any(|finding| finding.primitive == "RSA"));
        assert!(findings.iter().any(|finding| finding.primitive == "ECDSA"));
    }

    #[test]
    fn ignores_generic_sign_encrypt_and_exchange_methods() {
        let source = r#"
signer = make_signer()
signer.sign(message)
cipher = make_cipher()
cipher.encrypt(message)
worker.exchange(peer)
"#;

        assert!(scan_file("unrelated.py", source).unwrap().is_empty());
    }
}
