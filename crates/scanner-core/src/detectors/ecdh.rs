use crate::finding::{Confidence, Finding, Language};
use quote::ToTokens;
use std::collections::HashSet;
use syn::visit::{self, Visit};
use syn::{Block, Expr, ExprCall, ExprMethodCall, Local, Pat};

const ECDH_CALL_MARKERS: &[&str] = &[
    "EphemeralSecret::random",
    "EphemeralSecret::random_from_rng",
    "EphemeralSecret::new",
    "EphemeralSecret::generate",
    "StaticSecret::random_from_rng",
    "StaticSecret::random",
    "StaticSecret::new",
    "x25519_dalek::x25519",
    "x25519",
];
const ECDH_METHOD_MARKERS: &[&str] = &["diffie_hellman"];
const ECDH_ALIAS_METHODS: &[&str] = &["clone", "expect", "unwrap"];

pub struct EcdhVisitor<'a> {
    file: &'a str,
    findings: Vec<Finding>,
    ecdh_scopes: Vec<HashSet<String>>,
}

impl<'a> EcdhVisitor<'a> {
    fn new(file: &'a str) -> Self {
        Self {
            file,
            findings: Vec::new(),
            ecdh_scopes: vec![HashSet::new()],
        }
    }

    fn push(&mut self, line: usize, snippet: String, confidence: Confidence) {
        self.findings.push(Finding {
            file: self.file.to_string(),
            line,
            language: Language::Rust,
            primitive: "ECDH".to_string(),
            snippet,
            confidence,
            detector: "ecdh".to_string(),
        });
    }

    fn is_bound_secret(&self, name: &str) -> bool {
        self.ecdh_scopes
            .iter()
            .rev()
            .any(|scope| scope.contains(name))
    }

    fn is_ecdh_expression(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Path(path) => path
                .path
                .segments
                .last()
                .is_some_and(|segment| self.is_bound_secret(&segment.ident.to_string())),
            Expr::Reference(reference) => self.is_ecdh_expression(&reference.expr),
            Expr::Paren(paren) => self.is_ecdh_expression(&paren.expr),
            Expr::Group(group) => self.is_ecdh_expression(&group.expr),
            Expr::Try(try_expr) => self.is_ecdh_expression(&try_expr.expr),
            Expr::Call(call) => {
                let name = compact_tokens(&call.func.to_token_stream().to_string());
                ECDH_CALL_MARKERS
                    .iter()
                    .any(|marker| name.contains(&compact_tokens(marker)))
            }
            Expr::MethodCall(call) => {
                ECDH_ALIAS_METHODS.contains(&call.method.to_string().as_str())
                    && self.is_ecdh_expression(&call.receiver)
            }
            _ => false,
        }
    }

    fn bind_local(&mut self, local: &Local) {
        let Some(init) = &local.init else {
            return;
        };
        if self.is_ecdh_expression(&init.expr) {
            if let Pat::Ident(pattern) = &local.pat {
                if let Some(scope) = self.ecdh_scopes.last_mut() {
                    scope.insert(pattern.ident.to_string());
                }
            }
        }
    }
}

impl<'a, 'ast> Visit<'ast> for EcdhVisitor<'a> {
    fn visit_block(&mut self, node: &'ast Block) {
        self.ecdh_scopes.push(HashSet::new());
        visit::visit_block(self, node);
        let _ = self.ecdh_scopes.pop();
    }

    fn visit_local(&mut self, node: &'ast Local) {
        visit::visit_local(self, node);
        self.bind_local(node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        let name = compact_tokens(&node.func.to_token_stream().to_string());
        if ECDH_CALL_MARKERS
            .iter()
            .any(|marker| name.contains(&compact_tokens(marker)))
        {
            self.push(node_line(&Expr::Call(node.clone())), name, Confidence::High);
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let receiver = node.receiver.to_token_stream().to_string();
        let method = node.method.to_string();
        if self.is_ecdh_expression(&node.receiver) && ECDH_METHOD_MARKERS.contains(&method.as_str())
        {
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
    let mut visitor = EcdhVisitor::new(file);
    visitor.visit_file(&syntax);
    Ok(visitor.findings)
}

#[cfg(test)]
mod tests {
    use super::scan_rust_source;
    use crate::finding::Confidence;

    #[test]
    fn detects_ecdh_exchange_through_unwrapped_secret_binding() {
        let source = r#"
            fn exchange() {
                let alice_secret = EphemeralSecret::random(&mut rng).expect("rng");
                let shared = alice_secret.diffie_hellman(&bob_public);
            }
        "#;

        let findings = scan_rust_source("sample.rs", source).unwrap();
        assert!(findings.iter().any(|finding| {
            finding.confidence == Confidence::High
                && finding.snippet.contains("EphemeralSecret::random")
        }));
        assert!(findings.iter().any(|finding| {
            finding.confidence == Confidence::Medium
                && finding.snippet.starts_with("alice_secret.diffie_hellman")
        }));
    }

    #[test]
    fn detects_current_x25519_dalek_ephemeral_and_raw_x25519_apis() {
        let source = r#"
            use x25519_dalek::{EphemeralSecret, PublicKey};

            fn exchange() {
                let alice_secret = EphemeralSecret::random_from_rng(OsRng);
                let bob_public = PublicKey::from(&bob_secret);
                let shared = alice_secret.diffie_hellman(&bob_public);
                let raw_shared = x25519(secret_bytes, public_bytes);
            }
        "#;

        let findings = scan_rust_source("x25519_usage.rs", source).unwrap();
        assert!(findings.iter().any(|finding| {
            finding.confidence == Confidence::High
                && finding.snippet.contains("EphemeralSecret::random_from_rng")
        }));
        assert!(findings.iter().any(|finding| {
            finding.confidence == Confidence::Medium
                && finding.snippet.starts_with("alice_secret.diffie_hellman")
        }));
        assert!(findings.iter().any(|finding| {
            finding.confidence == Confidence::High && finding.snippet == "x25519"
        }));
    }

    #[test]
    fn ignores_unrelated_diffie_hellman_named_methods() {
        let source = r#"
            fn exchange() {
                let worker = make_worker();
                worker.diffie_hellman();
            }
        "#;

        assert!(scan_rust_source("sample.rs", source).unwrap().is_empty());
    }

    #[test]
    fn ecdh_secret_bindings_are_lexically_scoped() {
        let source = r#"
            fn exchange() {
                {
                    let secret = EphemeralSecret::random(&mut rng);
                }
                secret.diffie_hellman(&peer);
            }
        "#;

        let findings = scan_rust_source("sample.rs", source).unwrap();
        assert!(!findings.iter().any(|finding| {
            finding.confidence == Confidence::Medium && finding.snippet.contains("diffie_hellman")
        }));
    }
}
