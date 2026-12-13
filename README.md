# workflow-sec-audit

Lightweight GitHub Actions security and software supply-chain auditor built strictly on the Python standard library.

## Why

GitHub Actions workflows frequently hold privileged deployment tokens and repository write access. A single mutable third-party tag (`uses: vendor/action@v1`), `permissions: write-all`, unsafe `pull_request_target` checkout, or leaked PAT can compromise an entire open-source supply chain. `workflow-sec-audit` scans `.github/workflows/*.yml` in milliseconds without requiring external YAML parsers or heavy scanners.

## Features

- **Zero dependencies**: Pure Python 3.9+ standard library implementation.
- **Supply-chain SHA pinning checks**: Flags third-party actions not pinned to an immutable 40-character Git commit SHA (plus `--strict-pinning` for first-party actions).
- **Least-privilege enforcement**: Detects overly permissive `permissions: write-all` configurations.
- **Injection & `pull_request_target` detection**: Flags `pull_request_target` triggers, dangerous code checkouts under `pull_request_target`, and inline `${{ github.event.* }}` script injection vectors.
- **Hardcoded credential detection**: Catches hardcoded GitHub PATs, AWS keys, API keys, and literal env tokens with actionable remediation guidance.
- **CI-ready JSON output**: Supports `--json` for automated security gates.

## Usage

Scan all workflows inside a repository:

```bash
python src/workflow_sec_audit.py --repo .
```

Scan a specific workflow file and emit JSON:

```bash
python src/workflow_sec_audit.py --workflow .github/workflows/release.yml --json
```

Enforce strict SHA pinning across all actions (including `actions/*`):

```bash
python src/workflow_sec_audit.py --repo . --strict-pinning
```

## Example Output

Human-readable output:

```text
Workflow Security Audit: FAILED (1 file(s) scanned, 2 HIGH, 0 MEDIUM)
  [HIGH] .github/workflows/deploy.yml:3 (excessive-permissions)
    Issue: Workflow grants overly broad 'permissions: write-all' to GITHUB_TOKEN.
    Fix:   Declare 'permissions: contents: read' at the top level and grant minimal write scopes per job.
  [HIGH] .github/workflows/deploy.yml:8 (unpinned-third-party-action)
    Issue: Action 'vendor/deploy-action@v2' is pinned to mutable ref 'v2' instead of a full commit SHA.
    Fix:   Pin 'vendor/deploy-action' to a full 40-character Git commit SHA (e.g., vendor/deploy-action@<40-char-sha>).
```

JSON output (`--json`):

```json
{
  "scanned_files": 1,
  "passed": false,
  "high_count": 2,
  "medium_count": 0,
  "findings": [
    {
      "file": ".github/workflows/deploy.yml",
      "line": 3,
      "rule": "excessive-permissions",
      "severity": "HIGH",
      "message": "Workflow grants overly broad 'permissions: write-all' to GITHUB_TOKEN.",
      "remediation": "Declare 'permissions: contents: read' at the top level and grant minimal write scopes per job."
    }
  ]
}
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT License — Copyright (c) 2026 Shante Dubin. See [LICENSE](LICENSE).
