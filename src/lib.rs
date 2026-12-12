//! Finds and fixes security problems in GitHub Actions workflows.

pub mod audits;
pub mod finding;
pub mod resolver;
pub mod sarif;
pub mod workflow;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use finding::{apply_edits, Edit, Finding};
use resolver::ShaResolver;
use workflow::Workflow;

/// Scans a workflow file, or every `.yml` and `.yaml` file in a directory.
pub fn scan(path: &Path, resolver: Option<&dyn ShaResolver>) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for file in workflow_files(path)? {
        let read = std::fs::read_to_string(&file);
        let text = read.map_err(|e| format!("{}: {e}", file.display()))?;
        let workflow = Workflow::parse(&file, &text)?;
        findings.extend(audits::check(&workflow, resolver));
    }
    Ok(findings)
}

/// Applies the suggested fix of every finding that has one. Returns how many fixes were applied.
pub fn apply_fixes(findings: &[Finding]) -> Result<usize, String> {
    let mut edits_by_file: BTreeMap<PathBuf, Vec<Edit>> = BTreeMap::new();
    let mut count = 0;
    for finding in findings {
        if let Some(edits) = &finding.fix {
            count += 1;
            edits_by_file
                .entry(finding.file.clone())
                .or_default()
                .extend(edits.iter().cloned());
        }
    }
    for (file, edits) in edits_by_file {
        let read = std::fs::read_to_string(&file);
        let text = read.map_err(|e| format!("{}: {e}", file.display()))?;
        let lines: Vec<String> = text.lines().map(str::to_string).collect();
        let mut out = apply_edits(&lines, &edits).join("\n");
        if text.ends_with('\n') {
            out.push('\n');
        }
        std::fs::write(&file, out).map_err(|e| format!("{}: {e}", file.display()))?;
    }
    Ok(count)
}

fn workflow_files(path: &Path) -> Result<Vec<PathBuf>, String> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    let entries = std::fs::read_dir(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut files: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| is_workflow_file(path))
        .collect();
    files.sort();
    Ok(files)
}

fn is_workflow_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|x| x.to_str()),
        Some("yml" | "yaml")
    )
}
