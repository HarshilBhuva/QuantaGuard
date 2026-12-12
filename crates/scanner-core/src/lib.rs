pub mod detectors;
pub mod finding;
pub mod langs;

use anyhow::Context;
use finding::{Finding, ScanReport};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

pub fn scan_dir(root: &Path) -> anyhow::Result<ScanReport> {
    let mut findings: Vec<Finding> = Vec::new();
    let mut c_sources = Vec::new();

    for entry in WalkDir::new(root)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        let path = entry.path();
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        let file_str = path.to_string_lossy().to_string();

        let source = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(_) => continue, // skip binary/unreadable files
        };

        match ext {
            "rs" => findings.extend(
                langs::rust_ast::scan_file(&file_str, &source)
                    .with_context(|| format!("failed to scan source file {file_str}"))?,
            ),
            "py" => findings.extend(
                langs::python_ts::scan_file(&file_str, &source)
                    .with_context(|| format!("failed to scan source file {file_str}"))?,
            ),
            "c" | "h" => c_sources.push((file_str, source)),
            _ => {}
        }
    }

    let c_findings = langs::c_ts::scan_files(&c_sources)
        .context("failed to scan C source files with project-wide summaries")?;
    findings.extend(c_findings.into_iter().flatten());

    Ok(ScanReport { findings })
}
