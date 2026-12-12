use crate::finding::{Confidence, Finding, Language};
use quote::ToTokens;
use std::collections::HashSet;
use syn::visit::{self, Visit};
use syn::{Block, Expr, ExprCall, ExprMethodCall, Local, Pat};

const ECDSA_SIGNING_CALL_MARKERS: &[&str] = &[
    "SigningKey::from_bytes",
    "SigningKey::from_slice",
    "SigningKey::random",
];
const ECDSA_VERIFYING_CALL_MARKERS: &[&str] =
    &["VerifyingKey::from", "VerifyingKey::from_sec1_bytes"];
const ECDSA_SIGN_METHODS: &[&str] = &["sign", "sign_with_rng"];
const ECDSA_VERIFY_METHODS: &[&str] = &["verify", "verify_strict"];
const ECDSA_ALIAS_METHODS: &[&str] = &["clone", "expect", "unwrap"];

pub struct EcdsaVisitor<'a> {
    file: &'a str,
    findings: Vec<Finding>,
    signing_scopes: Vec<HashSet<String>>,
    verifying_scopes: Vec<HashSet<String>>,
    /// Generic SigningKey/VerifyingKey names are shared by Schnorr and EdDSA.
    /// Only classify them when the source context identifies an ECDSA API.
    ecdsa_context: bool,
}

impl<'a> EcdsaVisitor<'a> {
    fn new(file: &'a str) -> Self {
        Self {
            file,
            findings: Vec::new(),
            signing_scopes: vec![HashSet::new()],
            verifying_scopes: vec![HashSet::new()],
            ecdsa_context: file.to_ascii_lowercase().contains("ecdsa"),
        }
    }

    fn push(&mut self, line: usize, snippet: String, confidence: Confidence) {
        self.findings.push(Finding {
            file: self.file.to_string(),
            line,
            language: Language::Rust,
            primitive: "ECDSA".to_string(),
            snippet,
            confidence,
            detector: "ecdsa".to_string(),
        });
    }

    fn is_bound(&self, name: &str, scopes: &[HashSet<String>]) -> bool {
        scopes.iter().rev().any(|scope| scope.contains(name))
    }

    fn is_key_expression(&self, expr: &Expr, markers: &[&str], scopes: &[HashSet<String>]) -> bool {
        match expr {
            Expr::Path(path) => path
                .path
                .segments
                .last()
                .is_some_and(|segment| self.is_bound(&segment.ident.to_string(), scopes)),
            Expr::Reference(reference) => self.is_key_expression(&reference.expr, markers, scopes),
            Expr::Paren(paren) => self.is_key_expression(&paren.expr, markers, scopes),
            Expr::Group(group) => self.is_key_expression(&group.expr, markers, scopes),
            Expr::Try(try_expr) => self.is_key_expression(&try_expr.expr, markers, scopes),
            Expr::Call(call) => {
                let name = compact_tokens(&call.func.to_token_stream().to_string());
                markers
                    .iter()
                    .any(|marker| name.contains(&compact_tokens(marker)))
            }
            Expr::MethodCall(call) => {
                ECDSA_ALIAS_METHODS.contains(&call.method.to_string().as_str())
                    && self.is_key_expression(&call.receiver, markers, scopes)
            }
            _ => false,
        }
    }

    fn bind_local(&mut self, local: &Local) {
        let Some(init) = &local.init else {
            return;
        };
        let Pat::Ident(pattern) = &local.pat else {
            return;
        };

        let name = pattern.ident.to_string();
        if self.is_key_expression(&init.expr, ECDSA_SIGNING_CALL_MARKERS, &self.signing_scopes) {
            if let Some(scope) = self.signing_scopes.last_mut() {
                scope.insert(name.clone());
            }
        }
        if self.is_key_expression(
            &init.expr,
            ECDSA_VERIFYING_CALL_MARKERS,
            &self.verifying_scopes,
        ) {
            if let Some(scope) = self.verifying_scopes.last_mut() {
                scope.insert(name);
            }
        }
    }
}

impl<'a, 'ast> Visit<'ast> for EcdsaVisitor<'a> {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        let import = node.to_token_stream().to_string().to_ascii_lowercase();
        if import.contains("ecdsa") {
            self.ecdsa_context = true;
        }
        visit::visit_item_use(self, node);
    }

    fn visit_block(&mut self, node: &'ast Block) {
        self.signing_scopes.push(HashSet::new());
        self.verifying_scopes.push(HashSet::new());
        visit::visit_block(self, node);
        let _ = self.signing_scopes.pop();
        let _ = self.verifying_scopes.pop();
    }

    fn visit_local(&mut self, node: &'ast Local) {
        visit::visit_local(self, node);
        self.bind_local(node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        let name = compact_tokens(&node.func.to_token_stream().to_string());
        if self.ecdsa_context
            && ECDSA_SIGNING_CALL_MARKERS
                .iter()
                .chain(ECDSA_VERIFYING_CALL_MARKERS.iter())
                .any(|marker| name.contains(&compact_tokens(marker)))
        {
            self.push(node_line(&Expr::Call(node.clone())), name, Confidence::High);
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let receiver = node.receiver.to_token_stream().to_string();
        let method = node.method.to_string();
        let is_signing_call = self.ecdsa_context
            && ECDSA_SIGN_METHODS.contains(&method.as_str())
            && self.is_key_expression(
                &node.receiver,
                ECDSA_SIGNING_CALL_MARKERS,
                &self.signing_scopes,
            );
        let is_verifying_call = self.ecdsa_context
            && ECDSA_VERIFY_METHODS.contains(&method.as_str())
            && self.is_key_expression(
                &node.receiver,
                ECDSA_VERIFYING_CALL_MARKERS,
                &self.verifying_scopes,
            );

        if is_signing_call || is_verifying_call {
            self.push(
                node_line(&Expr::MethodCall(node.clone())),
                format!("{receiver}.{method}(..)"),
                Confidence::Medium,
            );
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn compact_tokens(tokens: &str) -> String {
    tokens.replace(' ', "")
}

fn node_line(expr: &Expr) -> usize {
    use syn::spanned::Spanned;
    expr.span().start().line
}

pub fn scan_rust_source(file: &str, source: &str) -> anyhow::Result<Vec<Finding>> {
    let syntax = syn::parse_file(source)?;
    let mut visitor = EcdsaVisitor::new(file);
    visitor.visit_file(&syntax);
    Ok(visitor.findings)
}

#[cfg(test)]
mod tests {
    use super::scan_rust_source;
    use crate::finding::Confidence;

    #[test]
    fn detects_sign_and_verify_on_bound_ecdsa_keys() {
        let source = r#"
            use p256::ecdsa::{SigningKey, VerifyingKey};

            fn sign_and_verify() {
                let signing_key = SigningKey::random(&mut rng);
                let signature = signing_key.sign(message);
                let verifying_key = VerifyingKey::from(&signing_key);
                verifying_key.verify(message, &signature).unwrap();
            }
        "#;

        let findings = scan_rust_source("sample.rs", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.confidence == Confidence::Medium)
                .count(),
            2
        );
        assert!(findings
            .iter()
            .any(|finding| { finding.snippet.starts_with("signing_key.sign") }));
        assert!(findings
            .iter()
            .any(|finding| { finding.snippet.starts_with("verifying_key.verify") }));
    }

    #[test]
    fn ignores_schnorr_and_eddsa_key_apis() {
        let schnorr = r#"
            use k256::schnorr::{SigningKey, VerifyingKey};

            fn sign_and_verify() {
                let signing_key = SigningKey::from_bytes(&secret).unwrap();
                let verifying_key = VerifyingKey::from_bytes(&public).unwrap();
                let signature = signing_key.sign(message);
                verifying_key.verify(message, &signature).unwrap();
            }
        "#;
        let eddsa = r#"
            use ed448_goldilocks::sign::{SigningKey, VerifyingKey};

            fn sign_and_verify() {
                let signing_key = SigningKey::from(secret);
                let verifying_key = VerifyingKey::from_bytes(&public).unwrap();
                let signature = signing_key.sign(message);
                verifying_key.verify(message, &signature).unwrap();
            }
        "#;

        assert!(scan_rust_source("schnorr.rs", schnorr).unwrap().is_empty());
        assert!(scan_rust_source("ed448.rs", eddsa).unwrap().is_empty());
    }

    #[test]
    fn ignores_unrelated_sign_and_verify_methods() {
        let source = r#"
            fn unrelated() {
                let signer = make_signer();
                signer.sign(message);
                let verifier = make_verifier();
                verifier.verify(message);
            }
        "#;

        assert!(scan_rust_source("sample.rs", source).unwrap().is_empty());
    }

    #[test]
    fn ecdsa_key_bindings_are_lexically_scoped() {
        let source = r#"
            fn unrelated() {
                {
                    let signing_key = SigningKey::random(&mut rng);
                }
                signing_key.sign(message);
            }
        "#;

        let findings = scan_rust_source("sample.rs", source).unwrap();
        assert!(!findings.iter().any(|finding| {
            finding.confidence == Confidence::Medium && finding.snippet.contains(".sign(")
        }));
    }
}
