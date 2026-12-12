use std::path::Path;

use workflow_warden::audits::check;
use workflow_warden::finding::{apply_edits, Finding, Severity};
use workflow_warden::resolver::ShaResolver;
use workflow_warden::workflow::Workflow;

const FAKE_SHA: &str = "1111111111111111111111111111111111111111";

struct FakeResolver;

impl ShaResolver for FakeResolver {
    fn resolve(&self, _repo: &str, _git_ref: &str) -> Result<String, String> {
        Ok(FAKE_SHA.to_string())
    }
}

fn load(name: &str) -> Workflow {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = dir.join(name);
    let text = std::fs::read_to_string(&path).expect("fixture exists");
    Workflow::parse(&path, &text).expect("fixture parses")
}

/// The workflow text after applying every suggested fix.
fn fixed(wf: &Workflow, findings: &[Finding]) -> String {
    let edits: Vec<_> = findings
        .iter()
        .filter_map(|f| f.fix.clone())
        .flatten()
        .collect();
    apply_edits(&wf.lines, &edits).join("\n") + "\n"
}

/// True when the fixed text parses and no audit flags it any more.
fn clean_after_fix(text: &str) -> bool {
    let path = Path::new("fixed.yml");
    let wf = Workflow::parse(path, text).expect("fixed workflow still parses");
    check(&wf, None).is_empty()
}

#[test]
fn template_injection_is_found_and_fixed() {
    let wf = load("template-injection.yml");
    let findings = check(&wf, None);
    let lines: Vec<usize> = findings.iter().map(|f| f.line).collect();
    assert_eq!(lines, vec![12, 16]);
    assert!(findings.iter().all(|f| f.audit == "template-injection"
        && f.severity == Severity::High
        && f.fix.is_some()));

    let text = fixed(&wf, &findings);
    assert!(text.contains("run: 'echo \"New issue: ${GITHUB_EVENT_ISSUE_TITLE}\"'"));
    assert!(text.contains("GITHUB_EVENT_ISSUE_TITLE: ${{ github.event.issue.title }}"));
    assert!(text.contains("echo \"${GITHUB_EVENT_ISSUE_BODY}\""));
    assert!(text.contains("GITHUB_EVENT_ISSUE_BODY: ${{ github.event.issue.body }}"));
    assert!(text.contains("SAFE: ${{ github.run_id }}"));
    assert!(clean_after_fix(&text));
}

#[test]
fn unpinned_actions_are_pinned_through_the_resolver() {
    let wf = load("unpinned.yml");

    let findings = check(&wf, None);
    assert_eq!(findings.len(), 2);
    assert!(findings
        .iter()
        .all(|f| f.audit == "unpinned-action" && f.fix.is_none()));

    let findings = check(&wf, Some(&FakeResolver));
    assert_eq!(findings.len(), 2);
    let text = fixed(&wf, &findings);
    assert!(text.contains(&format!("actions/checkout@{FAKE_SHA} # v4")));
    assert!(text.contains(&format!("actions/setup-node@{FAKE_SHA} # v4.0.0")));
    assert!(text.contains("./.github/actions/local"));
    assert!(clean_after_fix(&text));
}

#[test]
fn missing_permissions_gets_a_top_level_block() {
    let wf = load("missing-permissions.yml");
    let findings = check(&wf, None);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].audit, "permissions");
    assert_eq!(findings[0].severity, Severity::Medium);
    assert_eq!(findings[0].line, 3);

    let text = fixed(&wf, &findings);
    assert!(text.contains("permissions:\n  contents: read\njobs:"));
    assert!(clean_after_fix(&text));
}

#[test]
fn write_all_is_narrowed() {
    let wf = load("permissions-write-all.yml");
    let findings = check(&wf, None);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::High);
    assert_eq!(findings[0].line, 3);

    let text = fixed(&wf, &findings);
    assert!(text.contains("permissions:\n  contents: read\njobs:"));
    assert!(clean_after_fix(&text));
}

#[test]
fn pull_request_target_checkout_of_head_is_flagged_without_a_fix() {
    let wf = load("pull-request-target.yml");
    let findings = check(&wf, None);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].audit, "pull-request-target");
    assert_eq!(findings[0].severity, Severity::High);
    assert_eq!(findings[0].line, 11);
    assert!(findings[0].fix.is_none());
}

#[test]
fn clean_workflow_has_no_findings() {
    let wf = load("clean.yml");
    assert!(check(&wf, None).is_empty());
}
