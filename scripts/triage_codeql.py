#!/usr/bin/env python3
"""
=============================================================================
CodeQL Alert Triage Script
=============================================================================
Fetches CodeQL Code Scanning alerts for a pull request, deduplicates and
filters them based on a YAML config, maps severities to priorities, and
generates a Markdown summary report.

Usage:
    Set the following environment variables, then run:
        GITHUB_TOKEN        — GitHub personal access token (or GITHUB_TOKEN)
        GITHUB_REPOSITORY   — owner/repo (e.g. "myorg/myrepo")
        PR_NUMBER           — Pull request number

    python scripts/triage_codeql.py

Output:
    • Markdown summary printed to stdout
    • Markdown summary written to artifacts/codeql_summary.md
=============================================================================
"""

import fnmatch
import json
import os
import sys
from pathlib import Path

import requests
import yaml

# =============================================================================
# Constants
# =============================================================================

GITHUB_API_BASE = "https://api.github.com"
DEFAULT_CONFIG_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "triage_config.yml",
)
ARTIFACTS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "artifacts",
)

# =============================================================================
# Configuration
# =============================================================================


def load_config(config_path: str | None = None) -> dict:
    """Load triage configuration from a YAML file.

    Args:
        config_path: Path to the YAML config file.
                     Defaults to the repo-root triage_config.yml.

    Returns:
        Parsed configuration dictionary with guaranteed keys.
    """
    path = config_path or DEFAULT_CONFIG_PATH
    try:
        with open(path, "r", encoding="utf-8") as f:
            config = yaml.safe_load(f) or {}
    except FileNotFoundError:
        print(f"⚠️  Config file not found at {path}; using defaults.", file=sys.stderr)
        config = {}

    # Ensure required keys exist with sensible defaults
    config.setdefault("severity_mapping", {
        "error": "Critical",
        "warning": "High",
        "note": "Low",
    })
    config.setdefault("allowlist", [])
    config.setdefault("ignore_paths", [])

    return config


# =============================================================================
# GitHub API
# =============================================================================


def fetch_code_scanning_alerts(
    repo: str, pr_number: int, token: str
) -> list[dict]:
    """Fetch Code Scanning alerts for a given PR from the GitHub REST API.

    Uses the repository-level code scanning alerts endpoint and filters
    by the PR's head ref.

    Args:
        repo:      Repository in "owner/repo" format.
        pr_number: Pull request number.
        token:     GitHub API token.

    Returns:
        List of alert dictionaries from the API response.
    """
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    # First, get the PR details to find the head ref
    pr_url = f"{GITHUB_API_BASE}/repos/{repo}/pulls/{pr_number}"
    pr_resp = requests.get(pr_url, headers=headers, timeout=30)
    pr_resp.raise_for_status()
    head_ref = pr_resp.json().get("head", {}).get("ref", "")

    # Fetch code scanning alerts for the PR ref
    alerts_url = f"{GITHUB_API_BASE}/repos/{repo}/code-scanning/alerts"
    params = {"ref": head_ref, "per_page": 100, "state": "open"}

    all_alerts: list[dict] = []
    page = 1

    while True:
        params["page"] = page
        resp = requests.get(
            alerts_url, headers=headers, params=params, timeout=30
        )
        resp.raise_for_status()
        batch = resp.json()
        if not batch:
            break
        all_alerts.extend(batch)
        page += 1

    return all_alerts


# =============================================================================
# Filtering & Deduplication
# =============================================================================


def filter_alerts(alerts: list[dict], config: dict) -> list[dict]:
    """Filter alerts based on allowlisted rule IDs and ignored paths.

    Args:
        alerts: Raw list of alert dictionaries.
        config: Triage configuration dictionary.

    Returns:
        Filtered list of alert dictionaries.
    """
    allowlist = set(config.get("allowlist", []))
    ignore_paths = config.get("ignore_paths", [])

    filtered = []
    for alert in alerts:
        rule_id = alert.get("rule", {}).get("id", "")
        location = (
            alert.get("most_recent_instance", {}).get("location", {})
        )
        file_path = location.get("path", "")

        # Skip allowlisted rules
        if rule_id in allowlist:
            continue

        # Skip ignored paths
        if any(fnmatch.fnmatch(file_path, pattern) for pattern in ignore_paths):
            continue

        filtered.append(alert)

    return filtered


def deduplicate_alerts(alerts: list[dict]) -> list[dict]:
    """Remove duplicate alerts based on (rule_id, file, line) tuple.

    When duplicates exist, the first occurrence is kept.

    Args:
        alerts: List of alert dictionaries (pre-filtered).

    Returns:
        Deduplicated list of alert dictionaries.
    """
    seen: set[tuple[str, str, int]] = set()
    unique: list[dict] = []

    for alert in alerts:
        rule_id = alert.get("rule", {}).get("id", "")
        location = alert.get("most_recent_instance", {}).get("location", {})
        file_path = location.get("path", "")
        line = location.get("start_line", 0)

        key = (rule_id, file_path, line)
        if key not in seen:
            seen.add(key)
            unique.append(alert)

    return unique


# =============================================================================
# Severity Mapping
# =============================================================================


def map_severity(severity: str, config: dict) -> str:
    """Map a CodeQL severity string to a human-readable priority label.

    Args:
        severity: Raw severity from CodeQL (e.g. "error", "warning", "note").
        config:   Triage configuration dictionary.

    Returns:
        Mapped priority string (e.g. "Critical", "High", "Low").
    """
    mapping = config.get("severity_mapping", {})
    return mapping.get(severity, "Unknown")


# =============================================================================
# Markdown Generation
# =============================================================================


def generate_markdown_summary(alerts: list[dict], config: dict) -> str:
    """Generate a Markdown summary report from processed alerts.

    Args:
        alerts: Deduplicated and filtered list of alert dictionaries.
        config: Triage configuration dictionary.

    Returns:
        Markdown-formatted string.
    """
    if not alerts:
        return (
            "## ✅ CodeQL Triage Summary\n\n"
            "**No CodeQL alerts detected.** Great job — this PR looks clean!\n"
        )

    lines: list[str] = []

    # Header
    lines.append("## 🔍 CodeQL Triage Summary\n")
    lines.append(f"**{len(alerts)} alert(s) found** in this pull request.\n")

    # Findings table
    lines.append(
        "| # | Rule ID | Priority | File | Line | Description | Link |"
    )
    lines.append(
        "|---|---------|----------|------|------|-------------|------|"
    )

    for idx, alert in enumerate(alerts, start=1):
        rule = alert.get("rule", {})
        rule_id = rule.get("id", "unknown")
        description = rule.get("description", "N/A")
        severity = (
            alert.get("most_recent_instance", {})
            .get("message", {})
            .get("text", "")
        )
        raw_severity = alert.get("rule", {}).get("severity", "note")
        priority = map_severity(raw_severity, config)
        location = alert.get("most_recent_instance", {}).get("location", {})
        file_path = location.get("path", "")
        line = location.get("start_line", "–")
        html_url = alert.get("html_url", "#")

        # Truncate long descriptions
        short_desc = (
            description[:80] + "…" if len(description) > 80 else description
        )

        lines.append(
            f"| {idx} | `{rule_id}` | **{priority}** | "
            f"`{file_path}` | {line} | {short_desc} | "
            f"[View]({html_url}) |"
        )

    lines.append("")

    # Suggested next actions
    lines.append("### 📋 Suggested Next Actions\n")
    lines.append("- [ ] Review each finding and assess exploitability")
    lines.append("- [ ] Fix **Critical** and **High** priority items before merging")
    lines.append("- [ ] Add suppression comments for accepted false positives")
    lines.append(
        "- [ ] Update `triage_config.yml` allowlist for intentionally accepted risks"
    )
    lines.append("- [ ] Re-run CodeQL after fixes to confirm resolution")
    lines.append("")

    return "\n".join(lines)


# =============================================================================
# Output
# =============================================================================


def write_summary(markdown: str, output_dir: str | None = None) -> str:
    """Write the Markdown summary to the artifacts directory.

    Args:
        markdown:   Markdown content to write.
        output_dir: Override for the output directory path.

    Returns:
        Absolute path of the written file.
    """
    out_dir = output_dir or ARTIFACTS_DIR
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "codeql_summary.md")

    with open(out_path, "w", encoding="utf-8") as f:
        f.write(markdown)

    return out_path


# =============================================================================
# Main
# =============================================================================


def main() -> None:
    """Entry point — orchestrates fetching, filtering, and reporting."""

    # Read environment variables
    token = os.environ.get("GITHUB_TOKEN", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    pr_number_str = os.environ.get("PR_NUMBER", "")

    if not token:
        print("❌ GITHUB_TOKEN environment variable is required.", file=sys.stderr)
        sys.exit(1)
    if not repo:
        print("❌ GITHUB_REPOSITORY environment variable is required.", file=sys.stderr)
        sys.exit(1)
    if not pr_number_str:
        print("❌ PR_NUMBER environment variable is required.", file=sys.stderr)
        sys.exit(1)

    try:
        pr_number = int(pr_number_str)
    except ValueError:
        print(f"❌ PR_NUMBER must be an integer, got: {pr_number_str}", file=sys.stderr)
        sys.exit(1)

    # Load config
    config = load_config()

    # Fetch alerts from GitHub API
    try:
        raw_alerts = fetch_code_scanning_alerts(repo, pr_number, token)
    except requests.exceptions.HTTPError as e:
        print(f"❌ GitHub API error: {e}", file=sys.stderr)
        sys.exit(1)
    except requests.exceptions.RequestException as e:
        print(f"❌ Network error: {e}", file=sys.stderr)
        sys.exit(1)

    # Filter and deduplicate
    filtered = filter_alerts(raw_alerts, config)
    unique = deduplicate_alerts(filtered)

    # Generate summary
    markdown = generate_markdown_summary(unique, config)

    # Output
    print(markdown)
    out_path = write_summary(markdown)
    print(f"\n📄 Summary written to {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
