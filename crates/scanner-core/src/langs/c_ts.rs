use crate::finding::{Confidence, Finding, Language};
use std::collections::{HashMap, HashSet};
use tree_sitter::{Node, Parser};

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyFamily {
    Rsa,
    Ec,
    Dh,
    Ambiguous,
}

#[derive(Clone)]
struct CContext {
    rsa: bool,
    ecdh: bool,
    ecdsa: bool,
    evp_contexts: HashMap<String, KeyFamily>,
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
                    && (normalized.contains("evpdigestsign")
                        || normalized.contains("evpdigestverify")
                        || normalized.contains("evp_pkey_sign")
                        || normalized.contains("evp_pkey_verify"))),
            evp_contexts: HashMap::new(),
        }
    }
}

pub fn scan_file(file: &str, source: &str) -> anyhow::Result<Vec<Finding>> {
    scan_file_with_project_summaries(file, source, &HashMap::new())
}

/// Scan a set of C translation units with summaries from uniquely classified
/// helper definitions. Conflicting helper names are excluded rather than guessed.
pub(crate) fn scan_files(files: &[(String, String)]) -> anyhow::Result<Vec<Vec<Finding>>> {
    let mut project_summaries: HashMap<String, Option<KeyFamily>> = HashMap::new();

    loop {
        let known_summaries = project_summaries
            .iter()
            .filter_map(|(name, family)| family.map(|family| (name.clone(), family)))
            .collect::<HashMap<_, _>>();
        let mut changed = false;

        for (_, source) in files {
            let tree = parse_c(source)?;
            for (name, family) in
                collect_function_summaries(tree.root_node(), source, &known_summaries)
            {
                match project_summaries.get(&name).copied() {
                    Some(Some(existing)) if existing != family => {
                        project_summaries.insert(name, None);
                        changed = true;
                    }
                    Some(Some(_)) | Some(None) => {}
                    None => {
                        project_summaries.insert(name, Some(family));
                        changed = true;
                    }
                }
            }
        }

        if !changed {
            break;
        }
    }

    let project_summaries = project_summaries
        .into_iter()
        .filter_map(|(name, family)| family.map(|family| (name, family)))
        .collect::<HashMap<_, _>>();

    files
        .iter()
        .map(|(file, source)| scan_file_with_project_summaries(file, source, &project_summaries))
        .collect()
}

fn parse_c(source: &str) -> anyhow::Result<tree_sitter::Tree> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_c::language())
        .map_err(|error| anyhow::anyhow!("failed to load C grammar: {error}"))?;

    parser
        .parse(source, None)
        .ok_or_else(|| anyhow::anyhow!("tree-sitter did not return a C syntax tree"))
}

fn scan_file_with_project_summaries(
    file: &str,
    source: &str,
    project_summaries: &HashMap<String, KeyFamily>,
) -> anyhow::Result<Vec<Finding>> {
    let tree = parse_c(source)?;
    let context = CContext::from_source(file, source);
    let mut function_summaries = project_summaries.clone();
    // Resolve same-file helper chains, with local definitions taking precedence.
    loop {
        let local_summaries =
            collect_function_summaries(tree.root_node(), source, &function_summaries);
        let mut changed = false;
        for (name, family) in local_summaries {
            if function_summaries.get(&name).copied() != Some(family) {
                function_summaries.insert(name, family);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut functions = HashMap::new();
    collect_function_infos(
        tree.root_node(),
        file,
        source,
        &function_summaries,
        &mut functions,
    );
    propagate_function_contexts(&mut functions, &function_summaries);
    let function_contexts = functions
        .into_iter()
        .map(|(name, info)| (name, info.context))
        .collect::<HashMap<_, _>>();

    let mut findings = Vec::new();
    let mut seen = HashSet::new();
    visit_node(
        tree.root_node(),
        file,
        source,
        &context,
        &function_summaries,
        &function_contexts,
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
    function_summaries: &HashMap<String, KeyFamily>,
    function_contexts: &HashMap<String, CContext>,
    findings: &mut Vec<Finding>,
    seen: &mut HashSet<(usize, String)>,
) {
    let local_context = if node.kind() == "function_definition" {
        function_name(node, source)
            .and_then(|name| function_contexts.get(&name).cloned())
            .unwrap_or_else(|| CContext::from_source(file, node_text(node, source)))
    } else {
        context.clone()
    };

    if node.kind() == "call_expression" {
        if let Some(function) = node.child_by_field_name("function") {
            let function_name = compact(node_text(function, source)).to_ascii_lowercase();
            let call_text = node_text(node, source).trim();
            let normalized_call = compact(call_text).to_ascii_lowercase();
            let first_argument = node
                .child_by_field_name("arguments")
                .and_then(|arguments| arguments.named_child(0))
                .map(|argument| compact(node_text(argument, source)).to_ascii_lowercase())
                .unwrap_or_default();

            if let Some((primitive, confidence)) = classify_call(
                &function_name,
                &normalized_call,
                &first_argument,
                &local_context,
            ) {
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
            visit_node(
                child,
                file,
                source,
                &local_context,
                function_summaries,
                function_contexts,
                findings,
                seen,
            );
        }
    }
}

#[derive(Clone)]
struct FunctionInfo {
    parameters: Vec<String>,
    context: CContext,
    calls: Vec<FunctionCall>,
}

#[derive(Clone)]
struct FunctionCall {
    callee: String,
    arguments: Vec<String>,
}

fn collect_function_infos(
    node: Node<'_>,
    file: &str,
    source: &str,
    function_summaries: &HashMap<String, KeyFamily>,
    functions: &mut HashMap<String, FunctionInfo>,
) {
    if node.kind() == "function_definition" {
        if let Some(name) = function_name(node, source) {
            let mut context = CContext::from_source(file, node_text(node, source));
            let rsa_context = context.rsa;
            let ecdh_context = context.ecdh;
            let ecdsa_context = context.ecdsa;
            collect_evp_contexts(
                node,
                source,
                &mut context.evp_contexts,
                rsa_context,
                ecdh_context,
                ecdsa_context,
                function_summaries,
            );
            functions.insert(
                name,
                FunctionInfo {
                    parameters: function_parameters(node, source),
                    context,
                    calls: function_calls(node, source),
                },
            );
        }
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            collect_function_infos(child, file, source, function_summaries, functions);
        }
    }
}

fn propagate_function_contexts(
    functions: &mut HashMap<String, FunctionInfo>,
    function_summaries: &HashMap<String, KeyFamily>,
) {
    for _ in 0..functions.len() {
        let snapshots = functions
            .iter()
            .map(|(name, info)| {
                (
                    name.clone(),
                    info.context.evp_contexts.clone(),
                    info.calls.clone(),
                )
            })
            .collect::<Vec<_>>();
        let mut changed = false;

        for (_, caller_contexts, calls) in snapshots {
            for call in calls {
                let Some(callee) = functions.get_mut(&call.callee) else {
                    continue;
                };

                for (index, parameter) in callee.parameters.iter().enumerate() {
                    let Some(argument) = call.arguments.get(index) else {
                        continue;
                    };
                    let Some(family) =
                        family_for_argument(argument, &caller_contexts, function_summaries)
                    else {
                        continue;
                    };

                    let existing = callee.context.evp_contexts.get(parameter).copied();
                    let next = match existing {
                        None => family,
                        Some(current) if current == family => current,
                        Some(KeyFamily::Ambiguous) => KeyFamily::Ambiguous,
                        Some(_) => KeyFamily::Ambiguous,
                    };
                    if existing != Some(next) {
                        callee.context.evp_contexts.insert(parameter.clone(), next);
                        changed = true;
                    }
                }
            }
        }

        if !changed {
            break;
        }
    }
}

fn family_for_argument(
    argument: &str,
    caller_contexts: &HashMap<String, KeyFamily>,
    function_summaries: &HashMap<String, KeyFamily>,
) -> Option<KeyFamily> {
    if let Some(identifier) = simple_identifier(argument) {
        return caller_contexts
            .get(&identifier)
            .copied()
            .or_else(|| function_summaries.get(&identifier).copied());
    }

    let normalized = compact(argument).to_ascii_lowercase();
    let callee = normalized.split('(').next()?;
    function_summaries.get(callee).copied()
}

fn function_name(node: Node<'_>, source: &str) -> Option<String> {
    let declarator = node.child_by_field_name("declarator")?;
    let function_declarator = find_node_kind(declarator, "function_declarator")?;
    let name_node = function_declarator.child_by_field_name("declarator")?;
    find_identifier(name_node, source)
}

fn function_parameters(node: Node<'_>, source: &str) -> Vec<String> {
    let Some(declarator) = node.child_by_field_name("declarator") else {
        return Vec::new();
    };
    let Some(function_declarator) = find_node_kind(declarator, "function_declarator") else {
        return Vec::new();
    };
    let Some(parameters) = function_declarator.child_by_field_name("parameters") else {
        return Vec::new();
    };

    let mut names = Vec::new();
    for index in 0..parameters.named_child_count() {
        let Some(parameter) = parameters.named_child(index) else {
            continue;
        };
        if parameter.kind() == "parameter_declaration" {
            if let Some(declarator) = parameter.child_by_field_name("declarator") {
                if let Some(name) = find_identifier(declarator, source) {
                    names.push(name);
                }
            }
        }
    }
    names
}

fn function_calls(node: Node<'_>, source: &str) -> Vec<FunctionCall> {
    let mut calls = Vec::new();
    collect_function_calls(node, source, &mut calls);
    calls
}

fn collect_function_calls(node: Node<'_>, source: &str, calls: &mut Vec<FunctionCall>) {
    if node.kind() == "call_expression" {
        if let (Some(function), Some(arguments)) = (
            node.child_by_field_name("function"),
            node.child_by_field_name("arguments"),
        ) {
            let callee = compact(node_text(function, source)).to_ascii_lowercase();
            let arguments = (0..arguments.named_child_count())
                .filter_map(|index| arguments.named_child(index))
                .map(|argument| compact(node_text(argument, source)).to_ascii_lowercase())
                .collect();
            calls.push(FunctionCall { callee, arguments });
        }
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            collect_function_calls(child, source, calls);
        }
    }
}

fn simple_identifier(value: &str) -> Option<String> {
    let mut value = value.trim();
    while value.starts_with('&') || value.starts_with('*') {
        value = value[1..].trim_start();
    }
    if !value.is_empty()
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
    {
        Some(value.to_ascii_lowercase())
    } else {
        None
    }
}

fn collect_evp_contexts(
    node: Node<'_>,
    source: &str,
    contexts: &mut HashMap<String, KeyFamily>,
    rsa_context: bool,
    ecdh_context: bool,
    ecdsa_context: bool,
    function_summaries: &HashMap<String, KeyFamily>,
) {
    if node.kind() == "init_declarator" {
        if let (Some(declarator), Some(value)) = (
            node.child_by_field_name("declarator"),
            node.child_by_field_name("value"),
        ) {
            if let Some(variable) = find_identifier(declarator, source) {
                let initializer = compact(node_text(value, source)).to_ascii_lowercase();
                if let Some(family) =
                    family_from_initializer(&initializer, rsa_context, ecdh_context, ecdsa_context)
                {
                    contexts.insert(variable, family);
                } else if value.kind() == "identifier" {
                    let alias = node_text(value, source).trim().to_ascii_lowercase();
                    if let Some(family) = contexts
                        .get(&alias)
                        .copied()
                        .or_else(|| function_summaries.get(&alias).copied())
                    {
                        contexts.insert(variable, family);
                    }
                } else if value.kind() == "call_expression" {
                    if let Some(function) = value.child_by_field_name("function") {
                        let helper = compact(node_text(function, source)).to_ascii_lowercase();
                        if let Some(family) = function_summaries.get(&helper).copied() {
                            contexts.insert(variable, family);
                        }
                    }
                }
            }
        }
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            collect_evp_contexts(
                child,
                source,
                contexts,
                rsa_context,
                ecdh_context,
                ecdsa_context,
                function_summaries,
            );
        }
    }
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

    let family = context.evp_contexts.get(first_argument).copied();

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
            Some(KeyFamily::Dh | KeyFamily::Ambiguous) => None,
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
    fn propagates_helper_return_families_through_parameters_and_wrappers() {
        let source = r#"
EVP_PKEY_CTX *make_rsa_context(void) {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
}

EVP_PKEY_CTX *make_ec_context(void) {
    return EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
}

EVP_PKEY_CTX *make_dh_context(void) {
    return EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);
}

void encrypt_helper(EVP_PKEY_CTX *ctx) {
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_encrypt(ctx, output, &output_len, input, input_len);
}

void encrypt_wrapper(EVP_PKEY_CTX *ctx) {
    encrypt_helper(ctx);
}

void sign_helper(EVP_PKEY_CTX *ctx) {
    EVP_PKEY_sign_init(ctx);
    EVP_PKEY_sign(ctx, signature, &signature_len, digest, digest_len);
}

void ecdh_helper(EVP_PKEY_CTX *ctx) {
    EVP_PKEY_derive_init(ctx);
    EVP_PKEY_derive(ctx, secret, &secret_len);
}

void dh_helper(EVP_PKEY_CTX *ctx) {
    EVP_PKEY_derive_init(ctx);
    EVP_PKEY_derive(ctx, secret, &secret_len);
}

void ambiguous_derive_helper(EVP_PKEY_CTX *ctx) {
    EVP_PKEY_derive_init(ctx);
    EVP_PKEY_derive(ctx, secret, &secret_len);
}

void caller(void) {
    encrypt_wrapper(make_rsa_context());
    sign_helper(make_rsa_context());
    ecdh_helper(make_ec_context());
    dh_helper(make_dh_context());
    ambiguous_derive_helper(make_ec_context());
    ambiguous_derive_helper(make_dh_context());
}
"#;

        let findings = scan_file("helper_parameter_flow.c", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            2
        );
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "RSA-SIGN")
                .count(),
            2
        );
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "ECDH")
                .count(),
            2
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
