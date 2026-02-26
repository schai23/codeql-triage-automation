# CodeQL Triage Automation

> **Application security automation** — Run CodeQL on every pull request, triage alerts with a Python script, and post a summarized PR comment automatically.

---

## 📂 Repository Structure

```
codeql-triage-automation/
├── .github/workflows/
│   └── codeql.yml              # CI workflow: CodeQL analysis + triage
├── demo_vuln_app/
│   ├── vuln_app.js             # Intentionally vulnerable JS (for scanning)
│   └── vuln_app.py             # Intentionally vulnerable Python (for scanning)
├── scripts/
│   └── triage_codeql.py        # Alert triage & Markdown report generator
├── tests/
│   └── test_triage.py          # Unit tests (pytest)
├── artifacts/                  # Generated triage summaries (gitignored)
├── triage_config.yml           # Triage behavior configuration
├── requirements.txt            # Python dependencies
└── README.md                   # This file
```

---

## 🚀 How It Works

```
  PR Opened / Push to main
          │
          ▼
  ┌──────────────────────┐
  │  GitHub Actions       │
  │  CodeQL Analysis      │
  │  (JS/TS + Python)     │
  └──────────┬───────────┘
             │ SARIF uploaded → PR annotations
             ▼
  ┌──────────────────────┐
  │  triage_codeql.py     │
  │  Fetch & triage       │
  │  alerts via API       │
  └──────────┬───────────┘
             │
             ▼
  ┌──────────────────────┐
  │  PR Comment           │
  │  Markdown summary     │
  │  with findings table  │
  │  & action checklist   │
  └──────────────────────┘
```

### Workflow Steps

1. **CodeQL Analysis** — The `.github/workflows/codeql.yml` workflow runs CodeQL for JavaScript/TypeScript and Python on every `push` to `main` and every `pull_request`.
2. **SARIF Upload** — Results are uploaded to GitHub's Security tab and appear as inline PR annotations.
3. **Triage Script** — On PRs, `scripts/triage_codeql.py` fetches Code Scanning alerts from the GitHub REST API, deduplicates them, maps severities, and generates a Markdown summary.
4. **PR Comment** — The workflow posts the summary as a PR comment. If there are no alerts, it posts a short "all clear" message.

---

## 🛠 Setup

### Prerequisites

- Python 3.10+
- A GitHub repository with [Code Scanning](https://docs.github.com/en/code-security/code-scanning) enabled
- `GITHUB_TOKEN` with `security-events: read` and `pull-requests: write` permissions

### Installation

```bash
git clone https://github.com/<your-org>/codeql-triage-automation.git
cd codeql-triage-automation
pip install -r requirements.txt
```

---

## 🔧 Configuration

Edit **`triage_config.yml`** to customize triage behavior:

```yaml
# Map CodeQL severity to your priority labels
severity_mapping:
  error: "Critical"
  warning: "High"
  note: "Low"

# Rule IDs to suppress (known false positives or accepted risks)
allowlist:
  - "js/example-false-positive"

# Glob patterns for paths to exclude from reports
ignore_paths:
  - "node_modules/**"
  - "vendor/**"
  - ".venv/**"
```

| Key                | Description                                       |
|--------------------|---------------------------------------------------|
| `severity_mapping` | Maps CodeQL `error`/`warning`/`note` to labels    |
| `allowlist`        | Rule IDs to silently exclude from the report       |
| `ignore_paths`     | Glob patterns for file paths to skip               |

---

## 🧪 Running Locally

### Run the Triage Script

```bash
export GITHUB_TOKEN="ghp_your_token_here"
export GITHUB_REPOSITORY="owner/repo"
export PR_NUMBER="42"

python scripts/triage_codeql.py
```

The script outputs:
- **Markdown summary** to `stdout`
- **Summary file** to `artifacts/codeql_summary.md`

### Run Tests

```bash
python -m pytest tests/ -v
```

All tests validate the core triage logic (severity mapping, deduplication, filtering, Markdown generation) without requiring a live GitHub API connection.

---

## 📝 Demo Vulnerable Code

The `demo_vuln_app/` directory contains **intentionally vulnerable** sample applications for CodeQL to flag:

| File            | Vulnerabilities                                          |
|-----------------|----------------------------------------------------------|
| `vuln_app.js`   | Command injection, unsafe `eval()`, path traversal       |
| `vuln_app.py`   | SQL injection, command injection, path traversal          |

> ⚠️ **These files are for demonstration only.** They exist solely to produce CodeQL alerts for testing the triage pipeline. Do not deploy them.

---

## 📄 Example PR Comment

When alerts are found, the triage script posts a comment like:

> ## 🔍 CodeQL Triage Summary
>
> **3 alert(s) found** in this pull request.
>
> | # | Rule ID | Priority | File | Line | Description | Link |
> |---|---------|----------|------|------|-------------|------|
> | 1 | `js/command-line-injection` | **Critical** | `demo_vuln_app/vuln_app.js` | 30 | Command injection | [View](…) |
> | 2 | `js/eval-call` | **High** | `demo_vuln_app/vuln_app.js` | 45 | Unsafe eval usage | [View](…) |
> | 3 | `py/sql-injection` | **Critical** | `demo_vuln_app/vuln_app.py` | 60 | SQL injection vulnerability | [View](…) |
>
> ### 📋 Suggested Next Actions
> - [ ] Review each finding and assess exploitability
> - [ ] Fix **Critical** and **High** priority items before merging
> - [ ] Add suppression comments for accepted false positives

When no alerts are detected:

> ## ✅ CodeQL Triage Summary
>
> **No CodeQL alerts detected.** Great job — this PR looks clean!

---

## 📜 License

MIT
