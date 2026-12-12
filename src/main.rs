use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};

use workflow_warden::finding::{describe_edits, Finding, Severity};
use workflow_warden::resolver::{GithubResolver, ShaResolver};
use workflow_warden::{apply_fixes, sarif, scan};

#[derive(Parser)]
#[command(
    name = "workflow-warden",
    version,
    about = "Find and fix security problems in GitHub Actions workflows"
)]
struct Cli {
    /// A workflow file, or a directory of them
    #[arg(default_value = ".github/workflows")]
    path: PathBuf,

    /// Apply the suggested fixes in place, then report what is left
    #[arg(long)]
    fix: bool,

    /// Output format
    #[arg(long, value_enum, default_value = "text")]
    format: Format,

    /// Exit with status 1 when a finding is at least this severe
    #[arg(long, value_enum, default_value = "medium")]
    fail_on: Severity,

    /// Do not call the GitHub API, so SHA pinning fixes are not offered
    #[arg(long)]
    offline: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Sarif,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: &Cli) -> Result<ExitCode, String> {
    let github = GithubResolver::new(std::env::var("GITHUB_TOKEN").ok());
    let mut resolver: Option<&dyn ShaResolver> = Some(&github);
    if cli.offline {
        resolver = None;
    }

    let mut findings = scan(&cli.path, resolver)?;
    if cli.fix {
        let applied = apply_fixes(&findings)?;
        eprintln!("applied {applied} fix(es)");
        findings = scan(&cli.path, resolver)?;
    }

    match cli.format {
        Format::Sarif => {
            let report = serde_json::to_string_pretty(&sarif::to_sarif(&findings))
                .map_err(|e| e.to_string())?;
            println!("{report}");
        }
        Format::Text => print_text(&findings),
    }

    let failed = findings.iter().any(|f| f.severity >= cli.fail_on);
    Ok(if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn print_text(findings: &[Finding]) {
    for finding in findings {
        println!(
            "{}:{}: {} [{}] {}",
            finding.file.display(),
            finding.line,
            finding.severity.label(),
            finding.audit,
            finding.message
        );
        if let Some(edits) = &finding.fix {
            let text = std::fs::read_to_string(&finding.file).unwrap_or_default();
            let lines: Vec<String> = text.lines().map(str::to_string).collect();
            println!("  suggested fix:");
            for line in describe_edits(&lines, edits) {
                println!("    {line}");
            }
        }
    }
    if findings.is_empty() {
        println!("no findings");
    } else {
        println!("{} finding(s)", findings.len());
    }
}
