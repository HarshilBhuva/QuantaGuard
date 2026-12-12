use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Rust,
    Python,
    C,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub language: Language,
    /// Classical primitive identifier, e.g. "RSA-2048", "ECDH-P256", "ECDSA-P256"
    pub primitive: String,
    /// Raw matched snippet / call expression
    pub snippet: String,
    pub confidence: Confidence,
    /// Detector that produced this finding, e.g. "rsa", "ecdh", "ecdsa"
    pub detector: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct ScanReport {
    pub findings: Vec<Finding>,
}

impl ScanReport {
    pub fn to_json_pretty(&self) -> anyhow::Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}
