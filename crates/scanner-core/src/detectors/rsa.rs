use crate::finding::{Confidence, Finding, Language};
use quote::ToTokens;
use syn::visit::{self, Visit};
use syn::{Expr, ExprCall, ExprMethodCall};

/// Known RSA API call patterns across common Rust crates (`rsa`, `openssl`).
/// Matched against the trailing path segment / method name.
const RSA_CALL_MARKERS: &[&str] = &[
    "RsaPrivateKey::new",
    "RsaPublicKey::new",
    "Rsa::generate",
    "Rsa::private_key_from_pem",
    "Rsa::public_key_from_pem",
];

const RSA_METHOD_MARKERS: &[&str] = &["encrypt", "decrypt", "sign", "verify"];

pub struct RsaVisitor<'a> {
    pub file: &'a str,
    pub findings: Vec<Finding>,
}

impl<'a> RsaVisitor<'a> {
    pub fn new(file: &'a str) -> Self {
        Self {
            file,
            findings: Vec::new(),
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
}

impl<'a, 'ast> Visit<'ast> for RsaVisitor<'a> {
    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        let call_str = node.func.to_token_stream().to_string().replace(' ', "");
        if RSA_CALL_MARKERS
            .iter()
            .any(|m| call_str.contains(&m.replace(' ', "")))
        {
            let line = node_line(&Expr::Call(node.clone()));
            self.push(line, call_str, Confidence::High);
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let receiver_str = node.receiver.to_token_stream().to_string();
        let method = node.method.to_string();
        // Only flag if the receiver plausibly references an RSA key/object,
        // to avoid matching unrelated `.sign()`/`.verify()` calls.
        if receiver_str.to_lowercase().contains("rsa")
            && RSA_METHOD_MARKERS.contains(&method.as_str())
        {
            let line = node_line(&Expr::MethodCall(node.clone()));
            self.push(
                line,
                format!("{receiver_str}.{method}(..)"),
                Confidence::Medium,
            );
        }
        visit::visit_expr_method_call(self, node);
    }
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
