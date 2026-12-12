use crate::finding::{Confidence, Finding, Language};
use std::collections::HashSet;
use tree_sitter::{Node, Parser};

#[derive(Clone, Copy, Default)]
struct PythonImports {
    rsa: bool,
    ec_module: bool,
    ecdsa_package: bool,
}

#[derive(Clone, Copy, Default)]
struct PythonContext {
    rsa: bool,
    ecdsa: bool,
    ecdh: bool,
}

impl PythonContext {
    fn from_source(source: &str, imports: PythonImports) -> Self {
        let normalized = compact(source).to_ascii_lowercase();
        Self {
            rsa: normalized.contains("rsa.generate_private_key")
                || normalized.contains("rsa.generate")
                || normalized.contains("rsa.import_key")
                || (imports.rsa
                    && (normalized.contains("generate_private_key")
                        || normalized.contains("padding.oaep")
                        || normalized.contains("padding.pkcs1v15")
                        || normalized.contains("pkcs1_oaep")
                        || normalized.contains("pkcs1_15")
                        || normalized.contains("pss"))),
            ecdsa: normalized.contains(".ecdsa(")
                || (imports.ecdsa_package
                    && (normalized.contains("signingkey")
                        || normalized.contains("signing_key")
                        || normalized.contains("verifyingkey")
                        || normalized.contains("verifying_key"))),
            ecdh: normalized.contains(".ecdh(")
                || normalized.contains("x25519")
                || normalized.contains("curve25519")
                || (imports.ec_module
                    && normalized.contains(".exchange(")
                    && normalized.contains("ecdh")),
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

    let mut imports = PythonImports::default();
    collect_imports(tree.root_node(), source, &mut imports);

    let context = PythonContext::from_source(source, imports);
    let mut findings = Vec::new();
    let mut seen = HashSet::new();
    visit_node(
        tree.root_node(),
        file,
        source,
        &context,
        imports,
        &mut findings,
        &mut seen,
    );

    Ok(findings)
}

fn collect_imports(node: Node<'_>, source: &str, imports: &mut PythonImports) {
    if matches!(node.kind(), "import_statement" | "import_from_statement") {
        let import = compact(node_text(node, source)).to_ascii_lowercase();
        imports.rsa |= (import.contains("cryptography.hazmat.primitives.asymmetric")
            && import.contains("rsa"))
            || (import.contains("crypto.publickey") && import.contains("rsa"));
        imports.ec_module |= import.contains("cryptography.hazmat.primitives.asymmetric")
            && import.contains("ec");
        imports.ecdsa_package |= import.contains("ecdsaimport") || import.starts_with("importecdsa");
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            collect_imports(child, source, imports);
        }
    }
}

fn visit_node(
    node: Node<'_>,
    file: &str,
    source: &str,
    context: &PythonContext,
    imports: PythonImports,
    findings: &mut Vec<Finding>,
    seen: &mut HashSet<(usize, String)>,
) {
    let local_context = if matches!(node.kind(), "function_definition" | "class_definition") {
        let body = node
            .child_by_field_name("body")
            .map(|body| node_text(body, source))
            .unwrap_or_else(|| node_text(node, source));
        PythonContext::from_source(body, imports)
    } else {
        *context
    };

    if node.kind() == "call" {
        if let Some(function) = node.child_by_field_name("function") {
            let function_name = compact(node_text(function, source)).to_ascii_lowercase();
            let call_text = node_text(node, source).trim();
            let normalized_call = compact(call_text).to_ascii_lowercase();

            if let Some((primitive, confidence)) =
                classify_call(&function_name, &normalized_call, &local_context)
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
            visit_node(
                child,
                file,
                source,
                &local_context,
                imports,
                findings,
                seen,
            );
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
    if function.ends_with(".ecdsa")
        || (context.ecdsa
            && (function.contains("signingkey.generate")
                || function.contains("verifyingkey.from_string")))
    {
        return Some(("ECDSA", Confidence::High));
    }
    if (function.ends_with(".sign") || function.ends_with(".verify"))
        && context.ecdsa
        && (call.contains(".ecdsa(")
            || call.contains("signingkey")
            || call.contains("signing_key")
            || call.contains("verifying_key"))
    {
        return Some(("ECDSA", Confidence::Medium));
    }

    // ECDH key exchange. X25519 is included as an ECDH primitive.
    if function.ends_with(".ecdh")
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
    fn scopes_ecdh_context_to_the_function_using_it() {
        let source = r#"
from cryptography.hazmat.primitives.asymmetric import ec as elliptic

def perform_ecdh(private_key, peer):
    private_key.exchange(elliptic.ECDH(), peer)

def unrelated(client, peer):
    client.exchange(peer)
"#;

        let findings = scan_file("mixed_crypto.py", source).unwrap();
        let ecdh_findings: Vec<_> = findings
            .iter()
            .filter(|finding| finding.primitive == "ECDH")
            .collect();

        assert_eq!(ecdh_findings.len(), 1);
        assert!(ecdh_findings[0].snippet.contains("elliptic.ECDH"));
    }

    #[test]
    fn scopes_ecdsa_package_context_to_the_function_using_it() {
        let source = r#"
from ecdsa import SigningKey

def sign_with_ecdsa():
    signing_key = SigningKey.generate(curve=NIST256p)
    signing_key.sign(message)

def unrelated():
    signer = make_signer()
    signer.sign(message)
"#;

        let findings = scan_file("mixed_signers.py", source).unwrap();
        let ecdsa_findings: Vec<_> = findings
            .iter()
            .filter(|finding| finding.primitive == "ECDSA")
            .collect();

        assert_eq!(ecdsa_findings.len(), 2);
        assert!(ecdsa_findings
            .iter()
            .all(|finding| finding.snippet.contains("signing_key") || finding.snippet.contains("SigningKey")));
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
