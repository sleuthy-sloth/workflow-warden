# Workflow Warden

[![CI](https://github.com/sleuthy-sloth/workflow-warden/actions/workflows/ci.yml/badge.svg)](https://github.com/sleuthy-sloth/workflow-warden/actions/workflows/ci.yml)

A command-line linter for GitHub Actions workflows that finds common security problems and suggests a fix for each one. It can apply the fixes, emit SARIF for code scanning, or run as a GitHub Action that opens a pull request with the fixes.

## Checks

| Audit | Severity | What it finds | Suggested fix |
| --- | --- | --- | --- |
| `template-injection` | high | Untrusted values such as `github.event.issue.title` written into a `run:` script | Pass the value through an environment variable and read it from the script |
| `unpinned-action` | medium | `uses:` references to a tag or branch instead of a full commit SHA | Pin to the SHA the ref currently resolves to, keeping the ref as a comment (needs the GitHub API) |
| `permissions` | medium, high | No top-level `permissions` block, or `permissions: write-all` | Add `permissions: contents: read` |
| `pull-request-target` | high | A `pull_request_target` workflow that checks out pull request code | None. The fix depends on the workflow and is left to you |

## Usage

```sh
cargo install --path .

workflow-warden                      # scan .github/workflows
workflow-warden path/to/ci.yml       # scan one file
workflow-warden --fix                # apply the suggested fixes, then report what is left
workflow-warden --format sarif       # SARIF 2.1.0 on stdout
workflow-warden --fail-on high       # exit 1 only for high findings (default: medium)
workflow-warden --offline            # do not call the GitHub API
```

Set `GITHUB_TOKEN` to raise the GitHub API rate limit used for SHA pinning.

Exit status: `0` when nothing reaches `--fail-on`, `1` when something does, `2` on errors.

## GitHub Action

```yaml
permissions:
  contents: write        # to push the fix branch
  pull-requests: write   # to open the pull request

jobs:
  workflow-warden:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: sleuthy-sloth/workflow-warden@main
        with:
          open-pr: "true"
```

Inputs: `path`, `fail-on`, `format`, `fix`, `open-pr` and `token`. Without `open-pr`, the action reports findings and fails the job when they reach `fail-on`.

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all
```

Each audit lives in `src/audits.rs`. Its fixture workflows are in `tests/fixtures/`, and `tests/audits.rs` checks each finding and fix against them.

## Limitations

- Only the four checks above. Other ecosystems (Dependabot, pre-commit, GitLab) are not covered.
- Template injection covers `run:` scripts only, not `with:` inputs such as `actions/github-script`.
- Fixes are line-based. Workflows with unusual layouts, such as flow-style `env:` maps, get the finding without an automatic fix.
- There is no inline suppression yet.

## License

MIT. See [LICENSE](LICENSE).
