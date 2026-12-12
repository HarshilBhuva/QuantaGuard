use crate::finding::{Confidence, Finding, Language};
use std::collections::{HashMap, HashSet};
use tree_sitter::{Node, Parser};

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyFamily {
    Rsa,
    Ec,
    Dh,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParameterOperation {
    Encrypt,
    Sign,
    Derive,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ParameterUse {
    parameter_index: usize,
    operation: ParameterOperation,
}

struct FunctionSummaries {
    return_families: HashMap<String, KeyFamily>,
    parameter_uses: HashMap<String, Vec<ParameterUse>>,
}

#[derive(Clone, Copy)]
struct ContextBinding {
    offset: usize,
    family: Option<KeyFamily>,
}

struct ContextResolver<'a> {
    source: &'a str,
    contexts: &'a HashMap<String, Vec<ContextBinding>>,
    rsa_context: bool,
    ecdh_context: bool,
    ecdsa_context: bool,
    function_summaries: &'a HashMap<String, KeyFamily>,
}

impl ContextResolver<'_> {
    fn family_for_value(&self, value: Node<'_>, byte_offset: usize) -> Option<KeyFamily> {
        match value.kind() {
            "identifier" => {
                let name = node_text(value, self.source).trim().to_ascii_lowercase();
                context_family_at(self.contexts, &name, byte_offset)
                    .or_else(|| self.function_summaries.get(&name).copied())
            }
            "call_expression" => {
                if let Some(family) = family_from_initializer(
                    &compact(node_text(value, self.source)).to_ascii_lowercase(),
                    self.rsa_context,
                    self.ecdh_context,
                    self.ecdsa_context,
                ) {
                    return Some(family);
                }
                value
                    .child_by_field_name("function")
                    .map(|function| {
                        compact(node_text(function, self.source)).to_ascii_lowercase()
                    })
                    .and_then(|name| self.function_summaries.get(&name).copied())
            }
            _ => family_from_initializer(
                &compact(node_text(value, self.source)).to_ascii_lowercase(),
                self.rsa_context,
                self.ecdh_context,
                self.ecdsa_context,
            ),
        }
    }
}

fn insert_context_binding(
    contexts: &mut HashMap<String, Vec<ContextBinding>>,
    variable: String,
    offset: usize,
    family: Option<KeyFamily>,
) {
    contexts
        .entry(variable)
        .or_default()
        .push(ContextBinding { offset, family });
}

fn context_family_at(
    contexts: &HashMap<String, Vec<ContextBinding>>,
    variable: &str,
    byte_offset: usize,
) -> Option<KeyFamily> {
    contexts
        .get(variable)?
        .iter()
        .filter(|binding| binding.offset <= byte_offset)
        .max_by_key(|binding| binding.offset)?
        .family
}

fn collect_function_summaries(
    root: Node<'_>,
    source: &str,
    known_summaries: &HashMap<String, KeyFamily>,
) -> HashMap<String, KeyFamily> {
    let mut summaries = HashMap::new();
    collect_function_summaries_recursive(root, source, known_summaries, &mut summaries);
    summaries
}

fn collect_function_summaries_recursive(
    node: Node<'_>,
    source: &str,
    known_summaries: &HashMap<String, KeyFamily>,
    summaries: &mut HashMap<String, KeyFamily>,
) {
    if node.kind() == "function_definition" {
        if let (Some(declarator), Some(body)) = (
            node.child_by_field_name("declarator"),
            node.child_by_field_name("body"),
        ) {
            if let Some(function_declarator) = find_node_kind(declarator, "function_declarator") {
                if let Some(name_node) = function_declarator.child_by_field_name("declarator") {
                    if let Some(name) = find_identifier(name_node, source) {
                        let context = CContext::from_source("", node_text(node, source));
                        if let Some(family) =
                            returned_context_family(body, source, &context, known_summaries)
                        {
                            summaries.insert(name, family);
                        }
                    }
                }
            }
        }
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            collect_function_summaries_recursive(child, source, known_summaries, summaries);
        }
    }
}

fn returned_context_family(
    node: Node<'_>,
    source: &str,
    context: &CContext,
    known_summaries: &HashMap<String, KeyFamily>,
) -> Option<KeyFamily> {
    if node.kind() == "return_statement" {
        let expression = compact(node_text(node, source)).to_ascii_lowercase();
        if let Some(family) =
            family_from_initializer(&expression, context.rsa, context.ecdh, context.ecdsa)
        {
            return Some(family);
        }

        if let Some(call) = find_node_kind(node, "call_expression") {
            if let Some(function) = call.child_by_field_name("function") {
                let helper = compact(node_text(function, source)).to_ascii_lowercase();
                return known_summaries.get(&helper).copied();
            }
        }
        return None;
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            if let Some(family) = returned_context_family(child, source, context, known_summaries) {
                return Some(family);
            }
        }
    }

    None
}

fn find_node_kind<'tree>(node: Node<'tree>, kind: &str) -> Option<Node<'tree>> {
    if node.kind() == kind {
        return Some(node);
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            if let Some(found) = find_node_kind(child, kind) {
                return Some(found);
            }
        }
    }

    None
}

fn family_from_initializer(
    initializer: &str,
    rsa_context: bool,
    ecdh_context: bool,
    ecdsa_context: bool,
) -> Option<KeyFamily> {
    if !initializer.contains("evp_pkey_ctx_new") {
        return None;
    }

    if initializer.contains("evp_pkey_rsa") || initializer.contains("\"rsa\"") {
        return Some(KeyFamily::Rsa);
    }
    if initializer.contains("evp_pkey_ec") || initializer.contains("\"ec\"") {
        return Some(KeyFamily::Ec);
    }
    if initializer.contains("evp_pkey_dh") || initializer.contains("\"dh\"") {
        return Some(KeyFamily::Dh);
    }

    if initializer.contains("evp_pkey_ctx_new_from_pkey") {
        match (rsa_context, ecdh_context || ecdsa_context) {
            (true, false) => return Some(KeyFamily::Rsa),
            (false, true) => return Some(KeyFamily::Ec),
            _ => {}
        }
    }

    None
}

fn find_identifier(node: Node<'_>, source: &str) -> Option<String> {
    if node.kind() == "identifier" {
        return Some(node_text(node, source).to_ascii_lowercase());
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            if let Some(identifier) = find_identifier(child, source) {
                return Some(identifier);
            }
        }
    }

    None
}

fn classify_call(
    function: &str,
    call: &str,
    first_argument: &str,
    context: &CContext,
    byte_offset: usize,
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

    if function == "ecdh_compute_key" {
        return Some(("ECDH", Confidence::High));
    }
    if matches!(
        function,
        "ecdsa_sign" | "ecdsa_verify" | "ecdsa_do_sign" | "ecdsa_do_verify"
    ) {
        return Some(("ECDSA", Confidence::High));
    }

    let family = context_family_at(&context.evp_contexts, first_argument, byte_offset);

    // EVP key-context constructors establish the family for later operations;
    // creating the context alone is not reported as a cryptographic operation.
    if function == "evp_pkey_ctx_new_id"
        || function == "evp_pkey_ctx_new_from_name"
        || function == "evp_pkey_ctx_new_from_pkey"
    {
        return None;
    }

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
    ) {
        return (family == Some(KeyFamily::Rsa)).then_some(("RSA", Confidence::Medium));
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
        return match family {
            Some(KeyFamily::Rsa) => Some(("RSA-SIGN", Confidence::Medium)),
            Some(KeyFamily::Ec) => Some(("ECDSA", Confidence::Medium)),
            _ => None,
        };
    }

    if matches!(
        function,
        "evp_pkey_derive_init" | "evp_pkey_derive_set_peer" | "evp_pkey_derive"
    ) {
        return match family {
            Some(KeyFamily::Ec) => Some(("ECDH", Confidence::Medium)),
            Some(KeyFamily::Dh) => None,
            _ if context.ecdh => Some(("ECDH", Confidence::Medium)),
            _ => None,
        };
    }

    // Legacy EC key creation is ambiguous by itself. Use the operation family
    // in the same function to avoid treating every EC key as an ECDH key.
    if matches!(function, "ec_key_new_by_curve_name" | "ec_key_generate_key") {
        if context.ecdh {
            return Some(("ECDH", Confidence::Medium));
        }
        if context.ecdsa {
            return Some(("ECDSA", Confidence::Medium));
        }
    }

    // Keep the full call available to the detector for future API variants
    // without assigning a primitive based on an untyped function name.
    let _ = call;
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
    fn tracks_evp_contexts_initialized_by_assignment() {
        let source = r#"
void caller(void) {
    EVP_PKEY_CTX *ctx;
    EVP_PKEY_CTX *alias;
    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_encrypt_init(ctx);
    alias = ctx;
    EVP_PKEY_encrypt_init(alias);
}
"#;

        let findings = scan_file("assignment_context.c", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            2
        );
    }

    #[test]
    fn tracks_evp_context_family_across_reassignment_in_source_order() {
        let source = r#"
void caller(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_encrypt_init(ctx);
    ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY_derive_init(ctx);
}
"#;

        let findings = scan_file("reassigned_context.c", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            1
        );
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "ECDH")
                .count(),
            1
        );
    }

    #[test]
    fn invalidates_evp_context_family_after_unknown_reassignment() {
        let source = r#"
void caller(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_encrypt_init(ctx);
    ctx = get_unclassified_context();
    EVP_PKEY_encrypt_init(ctx);
}
"#;

        let findings = scan_file("unknown_reassignment.c", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            1
        );
    }

    #[test]
    fn classifies_evp_operations_by_context_variable_family() {
        let source = r#"
void evp_operations(void) {
    EVP_PKEY_CTX *rsa_ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_CTX *rsa_alias = rsa_ctx;
    EVP_PKEY_encrypt_init(rsa_ctx);
    EVP_PKEY_encrypt(rsa_ctx, output, &output_len, input, input_len);
    EVP_PKEY_sign_init(rsa_alias);
    EVP_PKEY_sign(rsa_alias, signature, &signature_len, digest, digest_len);

    EVP_PKEY_CTX *ec_ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY_derive_init(ec_ctx);
    EVP_PKEY_derive_set_peer(ec_ctx, peer);
    EVP_PKEY_derive(ec_ctx, secret, &secret_len);

    EVP_PKEY_CTX *ec_sig_ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY_sign_init(ec_sig_ctx);
    EVP_PKEY_sign(ec_sig_ctx, signature, &signature_len, digest, digest_len);

    EVP_PKEY_CTX *dh_ctx = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);
    EVP_PKEY_derive_init(dh_ctx);
    EVP_PKEY_derive(dh_ctx, dh_secret, &dh_secret_len);
}
"#;

        let findings = scan_file("evp_crypto.c", source).unwrap();
        assert!(findings.iter().any(|finding| finding.primitive == "RSA"));
        assert!(findings
            .iter()
            .any(|finding| finding.primitive == "RSA-SIGN"));
        assert!(findings.iter().any(|finding| finding.primitive == "ECDH"));
        assert!(findings.iter().any(|finding| finding.primitive == "ECDSA"));
        assert!(!findings
            .iter()
            .any(|finding| finding.snippet.contains("dh_ctx")));
        assert!(findings.iter().all(|finding| {
            !finding.snippet.contains("EVP_PKEY_CTX_new_id")
                && !finding.snippet.contains("EVP_PKEY_CTX_new_from_name")
        }));
    }

    #[test]
    fn resolves_context_family_through_same_file_helper_parameter() {
        let source = r#"
void encrypt_with_context(EVP_PKEY_CTX *ctx) {
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_encrypt(ctx, output, &output_len, input, input_len);
}

void caller(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    encrypt_with_context(ctx);
}
"#;

        let findings = scan_file("parameter_helper.c", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            1
        );
        assert!(findings
            .iter()
            .any(|finding| finding.snippet.contains("encrypt_with_context")));
    }

    #[test]
    fn resolves_context_family_through_local_parameter_aliases() {
        let source = r#"
void encrypt_with_context(EVP_PKEY_CTX *ctx) {
    EVP_PKEY_CTX *alias = ctx;
    EVP_PKEY_CTX *assigned;
    assigned = alias;
    EVP_PKEY_encrypt_init(assigned);
}

void caller(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    encrypt_with_context(ctx);
}
"#;

        let findings = scan_file("parameter_alias.c", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            1
        );
    }

    #[test]
    fn resolves_context_family_through_cross_file_helper_parameter() {
        let helper = r#"
void sign_with_context(EVP_PKEY_CTX *ctx) {
    EVP_PKEY_sign_init(ctx);
    EVP_PKEY_sign(ctx, signature, &signature_len, digest, digest_len);
}
"#;
        let caller = r#"
void caller(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    sign_with_context(ctx);
}
"#;
        let files = vec![
            ("sign_helper.c".to_string(), helper.to_string()),
            ("caller.c".to_string(), caller.to_string()),
        ];

        let findings = super::scan_files(&files).unwrap();
        assert_eq!(
            findings[1]
                .iter()
                .filter(|finding| finding.primitive == "ECDSA")
                .count(),
            1
        );
    }

    #[test]
    fn resolves_evp_context_family_returned_by_local_helper() {
        let source = r#"
EVP_PKEY_CTX *make_rsa_context(void) {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
}

void perform_operation(void) {
    EVP_PKEY_CTX *ctx = make_rsa_context();
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_encrypt(ctx, output, &output_len, input, input_len);
}
"#;

        let findings = scan_file("helper_context.c", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            2
        );
        assert!(findings
            .iter()
            .all(|finding| !finding.snippet.contains("make_rsa_context")));
    }

    #[test]
    fn resolves_evp_context_family_from_helper_in_another_file() {
        let helper = r#"
EVP_PKEY_CTX *make_rsa_context(void) {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
}
"#;
        let caller = r#"
void perform_operation(void) {
    EVP_PKEY_CTX *ctx = make_rsa_context();
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_encrypt(ctx, output, &output_len, input, input_len);
}
"#;
        let files = vec![
            ("crypto_helpers.c".to_string(), helper.to_string()),
            ("consumer.c".to_string(), caller.to_string()),
        ];

        let findings = super::scan_files(&files).unwrap();
        assert_eq!(
            findings[1]
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            2
        );
    }

    #[test]
    fn resolves_chained_local_evp_context_helpers() {
        let source = r#"
EVP_PKEY_CTX *make_base_context(void) {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
}

EVP_PKEY_CTX *make_wrapped_context(void) {
    return make_base_context();
}

void perform_operation(void) {
    EVP_PKEY_CTX *ctx = make_wrapped_context();
    EVP_PKEY_encrypt_init(ctx);
}
"#;

        let findings = scan_file("chained_helpers.c", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            1
        );
    }

    #[test]
    fn resolves_chained_evp_context_helpers_across_files() {
        let base_helper = r#"
EVP_PKEY_CTX *make_base_context(void) {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
}
"#;
        let wrapper = r#"
EVP_PKEY_CTX *make_wrapped_context(void) {
    return make_base_context();
}
"#;
        let caller = r#"
void perform_operation(void) {
    EVP_PKEY_CTX *ctx = make_wrapped_context();
    EVP_PKEY_encrypt_init(ctx);
}
"#;
        let files = vec![
            ("base.c".to_string(), base_helper.to_string()),
            ("wrapper.c".to_string(), wrapper.to_string()),
            ("caller.c".to_string(), caller.to_string()),
        ];

        let findings = super::scan_files(&files).unwrap();
        assert_eq!(
            findings[2]
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            1
        );
    }

    #[test]
    fn rejects_conflicting_cross_file_helper_summaries() {
        let rsa_helper = r#"
EVP_PKEY_CTX *make_context(void) {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
}
"#;
        let ec_helper = r#"
EVP_PKEY_CTX *make_context(void) {
    return EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
}
"#;
        let caller = r#"
void perform_operation(void) {
    EVP_PKEY_CTX *ctx = make_context();
    EVP_PKEY_encrypt_init(ctx);
}
"#;
        let files = vec![
            ("rsa_helpers.c".to_string(), rsa_helper.to_string()),
            ("ec_helpers.c".to_string(), ec_helper.to_string()),
            ("consumer.c".to_string(), caller.to_string()),
        ];

        let findings = super::scan_files(&files).unwrap();
        assert!(!findings[2].iter().any(|finding| finding.primitive == "RSA"));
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
"#;

        let findings = scan_file("mixed.c", source).unwrap();
        assert!(findings.iter().any(|finding| finding.primitive == "ECDH"));
        assert!(!findings
            .iter()
            .any(|finding| finding.snippet.contains("EVP_PKEY_CTX_new_from_pkey")));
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
