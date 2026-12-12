use crate::finding::{Confidence, Finding, Language};
use std::collections::HashSet;
use tree_sitter::{Node, Parser};

#[derive(Clone)]
struct CContext {
    rsa: bool,
    ecdh: bool,
    ecdsa: bool,
}

impl CContext {
    fn from_source(file: &str, source: &str) -> Self {
        let normalized = compact(source).to_ascii_lowercase();
        let path = file.to_ascii_lowercase();
        Self {
            rsa: path.contains("rsa")
                || normalized.contains("evp_pkey_rsa")
                || normalized.contains("rsa_generate")
                || normalized.contains("rsa_public_encrypt"),
            ecdh: path.contains("ecdh")
                || normalized.contains("ecdh_compute_key")
                || (normalized.contains("evp_pkey_derive")
                    && (normalized.contains("evp_pkey_ec")
                        || normalized.contains("\"ec\"")
                        || normalized.contains("ecdh"))),
            ecdsa: normalized.contains("ecdsa_sign")
                || normalized.contains("ecdsa_verify")
                || normalized.contains("ecdsa_do_sign")
                || normalized.contains("ecdsa_do_verify")
                || (normalized.contains("evp_pkey_ec")
                    && (normalized.contains("evp_digestsign")
                        || normalized.contains("evp_digestverify")
                        || normalized.contains("evp_pkey_sign")
                        || normalized.contains("evp_pkey_verify"))),
        }
    }
}

pub fn scan_file(file: &str, source: &str) -> anyhow::Result<Vec<Finding>> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_c::language())
        .map_err(|error| anyhow::anyhow!("failed to load C grammar: {error}"))?;

    let tree = parser
        .parse(source, None)
        .ok_or_else(|| anyhow::anyhow!("tree-sitter did not return a C syntax tree"))?;

    let context = CContext::from_source(file, source);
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
    context: &CContext,
    findings: &mut Vec<Finding>,
    seen: &mut HashSet<(usize, String)>,
) {
    let local_context = if node.kind() == "function_definition" {
        CContext::from_source(file, node_text(node, source))
    } else {
        context.clone()
    };

    if node.kind() == "call_expression" {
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
                        language: Language::C,
                        primitive: primitive.to_string(),
                        snippet: call_text.to_string(),
                        confidence,
                        detector: "c-openssl".to_string(),
                    });
                }
            }
        }
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            visit_node(child, file, source, &local_context, findings, seen);
        }
    }
}

fn classify_call(
    function: &str,
    call: &str,
    context: &CContext,
) -> Option<(&'static str, Confidence)> {
    // Low-level RSA key creation, key generation, and encryption/decryption.
    if matches!(
        function,
        "rsa_new"
            | "rsa_generate_key_ex"
            | "rsa_generate_key"
            | "rsa_public_encrypt"
            | "rsa_private_decrypt"
            | "rsa_private_encrypt"
            | "rsa_public_decrypt"
    ) {
        return Some(("RSA", Confidence::High));
    }

    // Low-level RSA signature operations.
    if matches!(
        function,
        "rsa_sign" | "rsa_verify" | "rsa_sign_asn1_octet_string" | "rsa_verify_asn1_octet_string"
    ) {
        return Some(("RSA-SIGN", Confidence::High));
    }

    // Low-level elliptic-curve key exchange and signature operations.
    if function == "ecdh_compute_key" {
        return Some(("ECDH", Confidence::High));
    }
    if matches!(
        function,
        "ecdsa_sign" | "ecdsa_verify" | "ecdsa_do_sign" | "ecdsa_do_verify"
    ) {
        return Some(("ECDSA", Confidence::High));
    }

    // EVP key-context creation exposes the key family in the call arguments
    // or in the source-file context when a key object is passed in.
    if function == "evp_pkey_ctx_new_id" || function == "evp_pkey_ctx_new_from_name" {
        if call.contains("evp_pkey_rsa") || call.contains("\"rsa\"") {
            return Some(("RSA", Confidence::High));
        }
        if (call.contains("evp_pkey_ec") || call.contains("\"ec\"")) && context.ecdh {
            return Some(("ECDH", Confidence::Medium));
        }
        if (call.contains("evp_pkey_ec") || call.contains("\"ec\"")) && context.ecdsa {
            return Some(("ECDSA", Confidence::Medium));
        }
    }
    if function == "evp_pkey_ctx_new_from_pkey" {
        if context.rsa {
            return Some(("RSA", Confidence::Medium));
        }
        if context.ecdh {
            return Some(("ECDH", Confidence::Medium));
        }
        if context.ecdsa {
            return Some(("ECDSA", Confidence::Medium));
        }
    }

    // Generic EVP operations are classified using the key-family context
    // established by EVP_PKEY_RSA / EVP_PKEY_EC or the file's explicit APIs.
    if matches!(
        function,
        "evp_pkey_encrypt_init"
            | "evp_pkey_encrypt_init_ex"
            | "evp_pkey_encrypt"
            | "evp_pkey_decrypt_init"
            | "evp_pkey_decrypt_init_ex"
            | "evp_pkey_decrypt"
            | "evp_pkey_keygen_init"
            | "evp_pkey_generate"
    ) && context.rsa
    {
        return Some(("RSA", Confidence::Medium));
    }

    if matches!(
        function,
        "evp_pkey_sign_init"
            | "evp_pkey_sign"
            | "evp_pkey_verify_init"
            | "evp_pkey_verify"
            | "evp_digestsigninit"
            | "evp_digestverifyinit"
    ) {
        if context.rsa {
            return Some(("RSA-SIGN", Confidence::Medium));
        }
        if context.ecdsa {
            return Some(("ECDSA", Confidence::Medium));
        }
    }

    if matches!(
        function,
        "evp_pkey_derive_init" | "evp_pkey_derive_set_peer" | "evp_pkey_derive"
    ) && context.ecdh
    {
        return Some(("ECDH", Confidence::Medium));
    }

    // Legacy EC key creation is ambiguous by itself. Use the operation family
    // in the same file to avoid treating every EC key as an ECDH key.
    if matches!(function, "ec_key_new_by_curve_name" | "ec_key_generate_key") {
        if context.ecdh {
            return Some(("ECDH", Confidence::Medium));
        }
        if context.ecdsa {
            return Some(("ECDSA", Confidence::Medium));
        }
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
    fn detects_legacy_openssl_rsa_ecdh_and_ecdsa_calls() {
        let source = r#"
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/ecdh.h>

void crypto_operations(void) {
    RSA *rsa = RSA_new();
    RSA_generate_key_ex(rsa, 2048, exponent, NULL);
    RSA_public_encrypt(input_len, input, output, rsa, RSA_PKCS1_OAEP_PADDING);
    RSA_private_decrypt(output_len, output, plaintext, rsa, RSA_PKCS1_OAEP_PADDING);
    RSA_sign(NID_sha256, digest, digest_len, signature, &signature_len, rsa);
    RSA_verify(NID_sha256, digest, digest_len, signature, signature_len, rsa);

    EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EC_KEY_generate_key(ec);
    ECDH_compute_key(secret, secret_len, peer_public, ec, NULL);
    ECDSA_sign(0, digest, digest_len, signature, &signature_len, ec);
    ECDSA_verify(0, digest, digest_len, signature, signature_len, ec);
}
"#;

        let findings = scan_file("openssl_usage.c", source).unwrap();
        assert!(findings
            .iter()
            .any(|finding| finding.primitive == "RSA" && finding.confidence == Confidence::High));
        assert!(findings
            .iter()
            .any(|finding| finding.primitive == "RSA-SIGN"));
        assert!(findings.iter().any(|finding| finding.primitive == "ECDH"));
        assert!(findings.iter().any(|finding| finding.primitive == "ECDSA"));
        assert!(findings
            .iter()
            .all(|finding| finding.language == Language::C));
    }

    #[test]
    fn detects_evp_rsa_key_transport_and_ecdh_derivation() {
        let source = r#"
void evp_operations(void) {
    EVP_PKEY_CTX *rsa_ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_encrypt_init(rsa_ctx);
    EVP_PKEY_encrypt(rsa_ctx, output, &output_len, input, input_len);

    EVP_PKEY_CTX *ec_ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY_derive_init(ec_ctx);
    EVP_PKEY_derive_set_peer(ec_ctx, peer);
    EVP_PKEY_derive(ec_ctx, secret, &secret_len);
}
"#;

        let findings = scan_file("evp_crypto.c", source).unwrap();
        assert!(findings.iter().any(|finding| finding.primitive == "RSA"));
        assert!(findings.iter().any(|finding| finding.primitive == "ECDH"));
    }

    #[test]
    fn does_not_leak_evp_key_family_context_between_functions() {
        let source = r#"
void exchange(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY_derive_init(ctx);
}

void unrelated(void) {
    EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NULL);
}

void finite_field_dh(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);
    EVP_PKEY_derive_init(ctx);
    EVP_PKEY_derive(ctx, secret, &secret_len);
}
"#;

        let findings = scan_file("mixed.c", source).unwrap();
        assert!(findings.iter().any(|finding| finding.primitive == "ECDH"));
        assert!(!findings
            .iter()
            .any(|finding| finding.snippet.contains("EVP_PKEY_CTX_new_from_pkey")));
        assert!(!findings
            .iter()
            .any(|finding| finding.snippet.contains("EVP_PKEY_derive(ctx, secret")));
    }

    #[test]
    fn ignores_unrelated_function_names() {
        let source = r#"
void unrelated(void) {
    key_sign();
    key_verify();
    socket_encrypt();
    peer_exchange();
}
"#;

        assert!(scan_file("unrelated.c", source).unwrap().is_empty());
    }
}
