# VulnHunter GitHub Action — Spec

Build a GitHub Action that runs VulnHunter security scanning on PRs and pushes.

## Usage in workflow (.github/workflows/vulnhunter.yml)
```yaml
name: Security Scan
on: [push, pull_request]
jobs:
  vulnhunter:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: kingclaw/vulnhunter-action@v1
        with:
          api-key: ${{ secrets.VULNHUNTER_API_KEY }}
          path: './src'               # optional, default '.'
          fail-on: 'high'             # optional: critical, high, medium, low, never
          format: 'sarif'             # optional: table, json, sarif
          languages: 'js,ts,py,sol'   # optional, auto-detect by default
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: vulnhunter-results.sarif
```

## Action Inputs
| Input | Required | Default | Description |
|-------|----------|---------|-------------|
| api-key | Yes | - | VulnHunter API key |
| path | No | '.' | Path to scan |
| fail-on | No | 'high' | Minimum severity to fail the check (critical/high/medium/low/never) |
| format | No | 'table' | Output format (table/json/sarif) |
| languages | No | 'auto' | Comma-separated language filter |
| max-file-size | No | '50000' | Max file size in bytes to scan |

## Action Outputs
| Output | Description |
|--------|-------------|
| total | Total vulnerabilities found |
| critical | Critical count |
| high | High count |
| medium | Medium count |
| low | Low count |
| results-path | Path to results file |

## How it works
1. Recursively find source files in `path`
2. Filter by language extensions
3. For each file, call POST /api/scan with the code
4. Aggregate results
5. If format=sarif, write SARIF file for GitHub code scanning integration
6. If any vuln severity >= fail-on threshold, exit 1 (fail the check)
7. Output summary to GitHub Actions summary ($GITHUB_STEP_SUMMARY)
8. Post inline annotations on the PR using @actions/core

## Tech
- TypeScript compiled to single JS file with ncc
- Uses @actions/core, @actions/github, @actions/glob
- action.yml at repo root

## API Endpoint
- https://vulnhunter.kingclaw.tech/api/scan
- Fallback: http://134.199.142.165:8300/api/scan

## SARIF Output
Generate valid SARIF v2.1.0 for GitHub Advanced Security integration.
Each vulnerability maps to a SARIF result with:
- ruleId: CWE ID or vuln-xxx
- level: error/warning/note based on severity
- message: explanation
- location: file + region if available

## Files
- action.yml (action metadata)
- src/index.ts (main logic)
- src/scanner.ts (API calls)
- src/sarif.ts (SARIF generation)
- dist/index.js (compiled, committed)
- README.md with usage examples and badges
