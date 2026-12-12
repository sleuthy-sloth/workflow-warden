//! Findings, the line-level edits that fix them, and how edits are applied.

use std::collections::HashMap;
use std::path::PathBuf;

/// How serious a finding is. Variants are ordered, so `>=` compares severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum)]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Low => "note",
            Severity::Medium => "warning",
            Severity::High => "error",
        }
    }
}

/// One change to a workflow file. Line numbers are 1-based and refer to the original file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Edit {
    Replace { line: usize, text: String },
    InsertBefore { line: usize, text: String },
    InsertAfter { line: usize, text: String },
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub audit: &'static str,
    pub severity: Severity,
    pub file: PathBuf,
    pub line: usize,
    pub message: String,
    /// The suggested change, when one can be made safely.
    pub fix: Option<Vec<Edit>>,
}

/// Applies edits to the lines of a file and returns the new lines.
pub fn apply_edits(lines: &[String], edits: &[Edit]) -> Vec<String> {
    let mut replace: HashMap<usize, Vec<String>> = HashMap::new();
    let mut before: HashMap<usize, Vec<String>> = HashMap::new();
    let mut after: HashMap<usize, Vec<String>> = HashMap::new();
    for edit in edits {
        match edit {
            Edit::Replace { line, text } => {
                replace.insert(*line, split(text));
            }
            Edit::InsertBefore { line, text } => {
                before.entry(*line).or_default().extend(split(text));
            }
            Edit::InsertAfter { line, text } => {
                after.entry(*line).or_default().extend(split(text));
            }
        }
    }

    let mut out = Vec::new();
    for line in 1..=lines.len() + 1 {
        if let Some(added) = before.get(&line) {
            out.extend(added.iter().cloned());
        }
        if line <= lines.len() {
            match replace.get(&line) {
                Some(new) => out.extend(new.iter().cloned()),
                None => out.push(lines[line - 1].clone()),
            }
            if let Some(added) = after.get(&line) {
                out.extend(added.iter().cloned());
            }
        }
    }
    out
}

/// A diff-like view of edits, for showing a suggested fix.
pub fn describe_edits(lines: &[String], edits: &[Edit]) -> Vec<String> {
    let mut out = Vec::new();
    for edit in edits {
        match edit {
            Edit::Replace { line, text } => {
                if let Some(old) = lines.get(*line - 1) {
                    out.push(format!("- {old}"));
                }
                out.extend(split(text).into_iter().map(|t| format!("+ {t}")));
            }
            Edit::InsertBefore { text, .. } | Edit::InsertAfter { text, .. } => {
                out.extend(split(text).into_iter().map(|t| format!("+ {t}")));
            }
        }
    }
    out
}

fn split(text: &str) -> Vec<String> {
    text.split('\n').map(str::to_string).collect()
}
