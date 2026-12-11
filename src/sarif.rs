//! SARIF 2.1.0 output, for upload to GitHub code scanning.

use serde_json::{json, Value};

use crate::finding::Finding;

const RULES: &[(&str, &str)] = &[
    ("template-injection", "Untrusted input interpolated into a run script"),
    ("unpinned-action", "Action not pinned to a full commit SHA"),
    ("permissions", "Missing or overly broad GITHUB_TOKEN permissions"),
    ("pull-request-target", "Pull request code checked out in a pull_request_target workflow"),
];

pub fn to_sarif(findings: &[Finding]) -> Value {
    let rules: Vec<Value> = RULES
        .iter()
        .map(|(id, text)| json!({ "id": id, "shortDescription": { "text": text } }))
        .collect();
    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.audit,
                "level": f.severity.sarif_level(),
                "message": { "text": f.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.file.to_string_lossy().replace('\\', "/") },
                        "region": { "startLine": f.line.max(1) }
                    }
                }]
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "workflow-warden",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/sleuthy-sloth/workflow-warden",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}
