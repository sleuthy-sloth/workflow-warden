//! The audits. Each reads a parsed workflow and returns findings, with the edits that
//! fix them where a safe fix can be suggested.

use regex::{Captures, Regex};

use crate::finding::{Edit, Finding, Severity};
use crate::resolver::ShaResolver;
use crate::workflow::{first_key_pos, jobs, key_pos, steps, value_end, Workflow};
use marked_yaml::Node;

/// Expressions whose values can be chosen by whoever opens an issue, sends a pull request
/// or pushes a commit.
const UNTRUSTED: &[&str] = &[
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.pages",
    "github.event.commits",
    "github.event.head_commit.message",
    "github.event.head_commit.author.name",
    "github.event.head_commit.author.email",
    "github.event.workflow_run.head_branch",
    "github.head_ref",
];

/// Runs every audit over one workflow.
pub fn check(wf: &Workflow, resolver: Option<&dyn ShaResolver>) -> Vec<Finding> {
    let mut out = Vec::new();
    template_injection(wf, &mut out);
    unpinned_actions(wf, resolver, &mut out);
    permissions(wf, &mut out);
    pull_request_target(wf, &mut out);
    out
}

fn finding(
    wf: &Workflow,
    audit: &'static str,
    severity: Severity,
    line: usize,
    message: String,
    fix: Option<Vec<Edit>>,
) -> Finding {
    Finding {
        audit,
        severity,
        file: wf.path.clone(),
        line,
        message,
        fix,
    }
}

/// Untrusted `${{ }}` values written straight into a `run:` script. The fix moves each
/// value into an environment variable, which the script then reads.
fn template_injection(wf: &Workflow, out: &mut Vec<Finding>) {
    let expr_re = Regex::new(r"\$\{\{\s*([^}]*?)\s*\}\}").expect("static regex is valid");
    for step in steps(&wf.root) {
        let Some((line, col)) = key_pos(step, "run") else {
            continue;
        };
        let end = value_end(&wf.lines, line, col);

        let mut found: Vec<String> = Vec::new();
        for text in &wf.lines[line - 1..end] {
            for caps in expr_re.captures_iter(text) {
                let expr = caps[1].to_string();
                if is_untrusted(&expr) && !found.contains(&expr) {
                    found.push(expr);
                }
            }
        }
        if found.is_empty() {
            continue;
        }

        let indent = " ".repeat(col - 1);
        let mut edits = Vec::new();
        for ln in line..=end {
            let text = &wf.lines[ln - 1];
            let new_text = expr_re
                .replace_all(text, |caps: &Captures<'_>| {
                    let expr = &caps[1];
                    if is_untrusted(expr) {
                        format!("${{{}}}", env_name(expr))
                    } else {
                        caps[0].to_string()
                    }
                })
                .into_owned();
            if new_text != *text {
                edits.push(Edit::Replace {
                    line: ln,
                    text: new_text,
                });
            }
        }

        let entries: Vec<String> = found
            .iter()
            .map(|e| format!("{}: ${{{{ {} }}}}", env_name(e), e))
            .collect();
        let env_edit = match step.get_node("env") {
            None => {
                let mut text = vec![format!("{indent}env:")];
                text.extend(entries.iter().map(|e| format!("{indent}  {e}")));
                Some(Edit::InsertAfter {
                    line: end,
                    text: text.join("\n"),
                })
            }
            Some(Node::Mapping(env)) => match (key_pos(step, "env"), first_key_pos(env)) {
                (Some((env_line, _)), Some((child_line, child_col))) if child_line > env_line => {
                    let child_indent = " ".repeat(child_col - 1);
                    let text = entries
                        .iter()
                        .map(|e| format!("{child_indent}{e}"))
                        .collect::<Vec<_>>()
                        .join("\n");
                    Some(Edit::InsertAfter {
                        line: env_line,
                        text,
                    })
                }
                _ => None,
            },
            Some(_) => None,
        };
        let fix = env_edit.map(|env_edit| {
            edits.push(env_edit);
            edits
        });

        out.push(finding(
            wf,
            "template-injection",
            Severity::High,
            line,
            format!(
                "`run:` puts untrusted input ({}) straight into the script; pass it through an environment variable",
                found.join(", ")
            ),
            fix,
        ));
    }
}

/// `uses:` references that are not pinned to a full commit SHA. The fix pins the reference
/// to the SHA it currently resolves to, keeping the original ref as a comment.
fn unpinned_actions(wf: &Workflow, resolver: Option<&dyn ShaResolver>, out: &mut Vec<Finding>) {
    for map in jobs(&wf.root).into_iter().chain(steps(&wf.root)) {
        let (Some(uses), Some((line, _))) = (map.get_scalar("uses"), key_pos(map, "uses")) else {
            continue;
        };
        let value = uses.as_str();
        if value.starts_with("./") || value.starts_with("docker://") {
            continue;
        }
        let Some((repo, git_ref)) = value.rsplit_once('@') else {
            continue;
        };
        if is_full_sha(git_ref) {
            continue;
        }

        let fix = resolver
            .and_then(|r| r.resolve(repo, git_ref).ok())
            .and_then(|sha| {
                let text = &wf.lines[line - 1];
                let pinned = format!("@{git_ref}");
                text.contains(&pinned).then(|| {
                    vec![Edit::Replace {
                        line,
                        text: text.replacen(&pinned, &format!("@{sha} # {git_ref}"), 1),
                    }]
                })
            });

        out.push(finding(
            wf,
            "unpinned-action",
            Severity::Medium,
            line,
            format!("`{value}` is not pinned to a full commit SHA"),
            fix,
        ));
    }
}

/// `permissions: write-all`, and a workflow with no top-level permissions block while some
/// job has none of its own. The fixes narrow the token to `contents: read`.
fn permissions(wf: &Workflow, out: &mut Vec<Finding>) {
    let Some(root) = wf.root.as_mapping() else {
        return;
    };
    let job_maps = jobs(&wf.root);

    for map in std::iter::once(root).chain(job_maps.iter().copied()) {
        if let (Some(value), Some((line, col))) = (map.get_scalar("permissions"), key_pos(map, "permissions")) {
            if value.as_str() == "write-all" {
                let pad = " ".repeat(col - 1);
                out.push(finding(
                    wf,
                    "permissions",
                    Severity::High,
                    line,
                    "`permissions: write-all` gives the GITHUB_TOKEN every scope".to_string(),
                    Some(vec![Edit::Replace {
                        line,
                        text: format!("{pad}permissions:\n{pad}  contents: read"),
                    }]),
                ));
            }
        }
    }

    let missing_top_level = root.get_node("permissions").is_none()
        && job_maps.iter().any(|job| job.get_node("permissions").is_none());
    if missing_top_level {
        let (line, fix) = match key_pos(root, "jobs") {
            Some((jobs_line, _)) => (
                jobs_line,
                Some(vec![Edit::InsertBefore {
                    line: jobs_line,
                    text: "permissions:\n  contents: read".to_string(),
                }]),
            ),
            None => (1, None),
        };
        out.push(finding(
            wf,
            "permissions",
            Severity::Medium,
            line,
            "no top-level `permissions` block, so jobs without their own get the repository's default GITHUB_TOKEN scopes"
                .to_string(),
            fix,
        ));
    }
}

/// A `pull_request_target` workflow that checks out the pull request's code. That workflow
/// runs with secrets and write access, so this is reported without an automatic fix.
fn pull_request_target(wf: &Workflow, out: &mut Vec<Finding>) {
    if !triggers(&wf.root).iter().any(|t| t == "pull_request_target") {
        return;
    }
    for step in steps(&wf.root) {
        let Some(uses) = step.get_scalar("uses") else {
            continue;
        };
        let Some(with) = step.get_mapping("with") else {
            continue;
        };
        if !uses.as_str().starts_with("actions/checkout") {
            continue;
        }
        let checks_out_head = ["ref", "repository"]
            .iter()
            .filter_map(|key| with.get_scalar(key))
            .any(|value| {
                value.as_str().contains("github.event.pull_request.head")
                    || value.as_str().contains("github.head_ref")
            });
        if let (true, Some((line, _))) = (checks_out_head, key_pos(step, "uses")) {
            out.push(finding(
                wf,
                "pull-request-target",
                Severity::High,
                line,
                "checks out pull request code in a `pull_request_target` workflow, which has write access and secrets"
                    .to_string(),
                None,
            ));
        }
    }
}

fn triggers(root: &Node) -> Vec<String> {
    match root.as_mapping().and_then(|map| map.get_node("on")) {
        Some(Node::Scalar(s)) => vec![s.as_str().to_string()],
        Some(Node::Sequence(seq)) => seq
            .iter()
            .filter_map(|n| n.as_scalar())
            .map(|s| s.as_str().to_string())
            .collect(),
        Some(Node::Mapping(map)) => map.iter().map(|(k, _)| k.as_str().to_string()).collect(),
        _ => Vec::new(),
    }
}

fn is_untrusted(expr: &str) -> bool {
    UNTRUSTED.iter().any(|untrusted| expr.contains(untrusted))
}

/// The environment variable name for an expression: `github.event.issue.title` becomes
/// `GITHUB_EVENT_ISSUE_TITLE`.
fn env_name(expr: &str) -> String {
    let mut name = String::new();
    for c in expr.chars() {
        if c.is_ascii_alphanumeric() {
            name.push(c.to_ascii_uppercase());
        } else if !name.ends_with('_') {
            name.push('_');
        }
    }
    name.trim_matches('_').to_string()
}

fn is_full_sha(git_ref: &str) -> bool {
    git_ref.len() == 40 && git_ref.bytes().all(|b| b.is_ascii_hexdigit())
}
