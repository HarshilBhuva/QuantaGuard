use crate::finding::{Confidence, Finding, Language};
use quote::ToTokens;
use std::collections::HashSet;
use syn::visit::{self, Visit};
use syn::{Block, Expr, ExprCall, ExprMethodCall, Local, Pat};

/// Constructor/conversion APIs that establish an RSA-typed value.
const RSA_CALL_MARKERS: &[&str] = &[
    "RsaPrivateKey::new",
    "RsaPublicKey::new",
    "RsaPublicKey::from",
    "Rsa::generate",
    "Rsa::private_key_from_pem",
    "Rsa::public_key_from_pem",
    // rsa 0.10 key-generation API
    "PrivateKey::generate",
    "PrivateKey::generate_from_rng",
    "PrivateKey::new",
];

const RSA_KEY_TRANSPORT_METHODS: &[&str] = &["encrypt", "decrypt", "oaep_encrypt", "oaep_decrypt"];
const RSA_SIGNATURE_METHODS: &[&str] = &[
    "sign",
    "sign_with_rng",
    "try_sign",
    "try_sign_with_rng",
    "verify",
    "verify_strict",
];

const RSA_SIGNATURE_CALL_MARKERS: &[&str] = &[
    "pkcs1v15::SigningKey",
    "pss::SigningKey",
    "pkcs1v15::VerifyingKey",
    "pss::VerifyingKey",
];
const RSA_ALIAS_METHODS: &[&str] = &["clone", "expect", "public_key", "to_public_key", "unwrap"];

pub struct RsaVisitor<'a> {
    pub file: &'a str,
    pub findings: Vec<Finding>,
    /// Lexical scopes prevent a binding in one nested block from leaking into
    /// another. Each scope contains names proven to hold RSA key values.
    rsa_scopes: Vec<HashSet<String>>,
}

impl<'a> RsaVisitor<'a> {
    pub fn new(file: &'a str) -> Self {
        Self {
            file,
            findings: Vec::new(),
            rsa_scopes: vec![HashSet::new()],
        }
    }

    fn push(&mut self, line: usize, snippet: String, confidence: Confidence) {
        self.findings.push(Finding {
            file: self.file.to_string(),
            line,
            language: Language::Rust,
            primitive: "RSA".to_string(),
            snippet,
            confidence,
            detector: "rsa".to_string(),
        });
    }

    fn push_signature(&mut self, line: usize, snippet: String, confidence: Confidence) {
        self.findings.push(Finding {
            file: self.file.to_string(),
            line,
            language: Language::Rust,
            primitive: "RSA-SIGN".to_string(),
            snippet,
            confidence,
            detector: "rsa".to_string(),
        });
    }

    fn is_rsa_binding(&self, name: &str) -> bool {
        self.rsa_scopes
            .iter()
            .rev()
            .any(|scope| scope.contains(name))
    }

    fn is_rsa_expression(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Path(path) => path
                .path
                .segments
                .last()
                .is_some_and(|segment| self.is_rsa_binding(&segment.ident.to_string())),
            Expr::Reference(reference) => self.is_rsa_expression(&reference.expr),
            Expr::Paren(paren) => self.is_rsa_expression(&paren.expr),
            Expr::Group(group) => self.is_rsa_expression(&group.expr),
            Expr::Try(try_expr) => self.is_rsa_expression(&try_expr.expr),
            Expr::Call(call) => {
                let call_name = compact_tokens(&call.func.to_token_stream().to_string());
                let is_signature_key = RSA_SIGNATURE_CALL_MARKERS
                    .iter()
                    .any(|marker| call_name.contains(&compact_tokens(marker)))
                    && (call_name.contains("try_generate_from_rng")
                        || call_name.contains("::new"));
                is_signature_key
                    || RSA_CALL_MARKERS
                        .iter()
                        .any(|marker| call_name.contains(&compact_tokens(marker)))
            }
            Expr::MethodCall(call) => {
                RSA_ALIAS_METHODS.contains(&call.method.to_string().as_str())
                    && self.is_rsa_expression(&call.receiver)
            }
            _ => false,
        }
    }

    fn bind_rsa_local(&mut self, local: &Local) {
        let Some(init) = &local.init else {
            return;
        };
        if !self.is_rsa_expression(&init.expr) {
            return;
        }

        if let Pat::Ident(pattern) = &local.pat {
            if let Some(scope) = self.rsa_scopes.last_mut() {
                scope.insert(pattern.ident.to_string());
            }
        }
    }
}

impl<'a, 'ast> Visit<'ast> for RsaVisitor<'a> {
    fn visit_block(&mut self, node: &'ast Block) {
        self.rsa_scopes.push(HashSet::new());
        visit::visit_block(self, node);
        let _ = self.rsa_scopes.pop();
    }

    fn visit_local(&mut self, node: &'ast Local) {
        // Visit the initializer before introducing its binding. This preserves
        // left-to-right let semantics and allows aliases of known RSA keys.
        visit::visit_local(self, node);
        self.bind_rsa_local(node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        let call_name = compact_tokens(&node.func.to_token_stream().to_string());
        let line = node_line(&Expr::Call(node.clone()));
        if RSA_SIGNATURE_CALL_MARKERS
            .iter()
            .any(|marker| call_name.contains(&compact_tokens(marker)))
            && (call_name.contains("try_generate_from_rng") || call_name.contains("::new"))
        {
            self.push_signature(line, call_name, Confidence::High);
        } else if RSA_CALL_MARKERS
            .iter()
            .any(|marker| call_name.contains(&compact_tokens(marker)))
        {
            self.push(line, call_name, Confidence::High);
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let receiver = node.receiver.to_token_stream().to_string();
        let method = node.method.to_string();

        // Resolve the receiver through let-bindings instead of relying on its
        // spelling. Unrelated sign/verify/encrypt calls remain unclassified.
        if self.is_rsa_expression(&node.receiver) {
            let line = node_line(&Expr::MethodCall(node.clone()));
            let snippet = format!("{receiver}.{method}(..)");
            if RSA_SIGNATURE_METHODS.contains(&method.as_str()) {
                self.push_signature(line, snippet, Confidence::Medium);
            } else if RSA_KEY_TRANSPORT_METHODS.contains(&method.as_str()) {
                self.push(line, snippet, Confidence::Medium);
            }
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn compact_tokens(tokens: &str) -> String {
    tokens.replace(' ', "")
}

/// syn 2.x spans carry line info via proc_macro2; fall back to 0 if unavailable
/// (e.g. when parsing from a string without span preservation).
fn node_line(expr: &Expr) -> usize {
    use syn::spanned::Spanned;
    expr.span().start().line
}

pub fn scan_rust_source(file: &str, source: &str) -> anyhow::Result<Vec<Finding>> {
    let syntax = syn::parse_file(source)?;
    let mut visitor = RsaVisitor::new(file);
    visitor.visit_file(&syntax);
    Ok(visitor.findings)
}

#[cfg(test)]
mod tests {
    use super::scan_rust_source;
    use crate::finding::Confidence;

    #[test]
    fn detects_rsa_methods_when_variable_names_do_not_contain_rsa() {
        let source = r#"
            fn example() {
                let private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
                let public_key = RsaPublicKey::from(&private_key);
                public_key.encrypt(&mut rng, padding, data).unwrap();
                private_key.decrypt(padding, ciphertext).unwrap();
            }
        "#;

        let findings = scan_rust_source("sample.rs", source).unwrap();
        let method_findings: Vec<_> = findings
            .iter()
            .filter(|finding| finding.confidence == Confidence::Medium)
            .collect();

        assert_eq!(
            method_findings.len(),
            2,
            "detected method calls: {:?}",
            method_findings
                .iter()
                .map(|finding| &finding.snippet)
                .collect::<Vec<_>>()
        );
        assert!(method_findings
            .iter()
            .any(|finding| finding.snippet.starts_with("public_key.encrypt")));
        assert!(method_findings
            .iter()
            .any(|finding| finding.snippet.starts_with("private_key.decrypt")));
    }

    #[test]
    fn detects_rsa_010_key_transport_and_signature_constructors() {
        let source = r#"
            use rsa::{Generate, PrivateKey, pss};

            fn example() {
                let private_key = PrivateKey::generate();
                let public_key = private_key.to_public_key();
                public_key.oaep_encrypt::<Sha256>(message);
                private_key.oaep_decrypt::<Sha256>(ciphertext);
                let signing_key =
                    pss::SigningKey::<Sha256>::try_generate_from_rng(&mut rng).unwrap();
            }
        "#;

        let findings = scan_rust_source("rsa_usage.rs", source).unwrap();
        assert!(findings.iter().any(|finding| {
            finding.primitive == "RSA" && finding.snippet.contains("PrivateKey::generate")
        }));
        assert!(findings.iter().any(|finding| {
            finding.primitive == "RSA" && finding.snippet.contains("public_key.oaep_encrypt")
        }));
        assert!(findings.iter().any(|finding| {
            finding.primitive == "RSA" && finding.snippet.contains("private_key.oaep_decrypt")
        }));
        assert!(findings.iter().any(|finding| {
            finding.primitive == "RSA-SIGN" && finding.snippet.contains("pss::SigningKey")
        }));
    }

    #[test]
    fn signature_methods_are_classified_separately_from_key_transport() {
        let source = r#"
            use rsa::pss;

            fn example() {
                let signing_key =
                    pss::SigningKey::<Sha256>::try_generate_from_rng(&mut rng).unwrap();
                signing_key.sign_with_rng(&mut rng, message);

                let verifying_key = pss::VerifyingKey::<Sha256>::new(public_key);
                verifying_key.verify(message, signature);
            }
        "#;

        let findings = scan_rust_source("rsa_signatures.rs", source).unwrap();
        let signature_findings: Vec<_> = findings
            .iter()
            .filter(|finding| finding.primitive == "RSA-SIGN")
            .collect();

        assert_eq!(signature_findings.len(), 4);
        assert_eq!(
            signature_findings
                .iter()
                .filter(|finding| finding.confidence == Confidence::Medium)
                .count(),
            2
        );
        assert!(findings.iter().all(|finding| finding.primitive != "RSA"));
    }

    #[test]
    fn ignores_unrelated_methods_and_unbound_receivers() {
        let source = r#"
            fn example() {
                let signer = make_signer();
                signer.sign(message);
                let rsa_helper = make_helper();
                rsa_helper.encrypt(data);
            }
        "#;

        let findings = scan_rust_source("sample.rs", source).unwrap();
        assert!(findings.is_empty());
    }

    #[test]
    fn rsa_bindings_do_not_leak_out_of_nested_blocks() {
        let source = r#"
            fn example() {
                {
                    let private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
                }
                private_key.decrypt(padding, ciphertext);
            }
        "#;

        let findings = scan_rust_source("sample.rs", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.confidence == Confidence::Medium)
                .count(),
            0
        );
    }
}
