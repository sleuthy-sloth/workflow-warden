//! A parsed workflow file and helpers for finding keys and steps in it.

use std::path::{Path, PathBuf};

use marked_yaml::types::MarkedMappingNode;
use marked_yaml::{parse_yaml, Node};

/// A parsed workflow, with its source lines so that fixes can be made line by line.
pub struct Workflow {
    pub path: PathBuf,
    pub lines: Vec<String>,
    pub root: Node,
}

impl Workflow {
    pub fn parse(path: &Path, text: &str) -> Result<Self, String> {
        let parsed = parse_yaml(0, text);
        let root = parsed.map_err(|e| format!("{}: {e:?}", path.display()))?;
        Ok(Self {
            path: path.to_path_buf(),
            lines: text.lines().map(str::to_string).collect(),
            root,
        })
    }
}

/// The jobs of a workflow, as mappings.
pub fn jobs(root: &Node) -> Vec<&MarkedMappingNode> {
    root.as_mapping()
        .and_then(|map| map.get_node("jobs"))
        .and_then(Node::as_mapping)
        .map(|jobs| {
            jobs.iter()
                .filter_map(|(_, job)| job.as_mapping())
                .collect()
        })
        .unwrap_or_default()
}

/// Every step of every job, as mappings.
pub fn steps(root: &Node) -> Vec<&MarkedMappingNode> {
    jobs(root)
        .into_iter()
        .filter_map(|job| job.get_sequence("steps"))
        .flat_map(|seq| seq.iter().filter_map(Node::as_mapping))
        .collect()
}

/// The 1-based (line, column) where the key `key` of a mapping starts.
pub fn key_pos(map: &MarkedMappingNode, key: &str) -> Option<(usize, usize)> {
    map.iter()
        .find(|(k, _)| k.as_str() == key)
        .and_then(|(k, _)| k.span().start())
        .map(|m| (m.line(), m.column()))
}

/// The 1-based (line, column) where the first key of a mapping starts.
pub fn first_key_pos(map: &MarkedMappingNode) -> Option<(usize, usize)> {
    map.iter()
        .next()
        .and_then(|(k, _)| k.span().start())
        .map(|m| (m.line(), m.column()))
}

/// The last 1-based line of a value whose key starts at (`key_line`, `key_col`).
///
/// A value runs until the next line indented no deeper than its key, so this covers
/// single-line values and block scalars such as `run: |`.
pub fn value_end(lines: &[String], key_line: usize, key_col: usize) -> usize {
    let indent = key_col - 1;
    let mut last = key_line;
    for (i, line) in lines.iter().enumerate().skip(key_line) {
        if line.trim().is_empty() {
            continue;
        }
        if leading_spaces(line) <= indent {
            break;
        }
        last = i + 1;
    }
    last
}

fn leading_spaces(line: &str) -> usize {
    line.len() - line.trim_start().len()
}
