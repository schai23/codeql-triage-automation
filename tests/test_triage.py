"""
=============================================================================
Unit Tests for CodeQL Triage Script
=============================================================================
Tests cover: config loading, severity mapping, deduplication, path/allowlist
filtering, and Markdown generation.
=============================================================================
"""

import os
import tempfile
from pathlib import Path

import pytest
import yaml

# ---------------------------------------------------------------------------
# Import the triage module under test
# ---------------------------------------------------------------------------
# Adjust sys.path so we can import from scripts/
import sys

sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")
)

from triage_codeql import (
    deduplicate_alerts,
    filter_alerts,
    generate_markdown_summary,
    load_config,
    map_severity,
    write_summary,
)


# =============================================================================
# Fixtures
# =============================================================================

@pytest.fixture
def sample_config():
    """Return a typical triage config dict."""
    return {
        "severity_mapping": {
            "error": "Critical",
            "warning": "High",
            "note": "Low",
        },
        "allowlist": ["js/test-only-rule"],
        "ignore_paths": ["node_modules/**", "vendor/**"],
    }


@pytest.fixture
def sample_alerts():
    """Return a list of mock CodeQL alert dicts mimicking the GitHub API."""
    return [
        {
            "rule": {"id": "js/command-line-injection", "severity": "error", "description": "Command injection"},
            "most_recent_instance": {
                "location": {"path": "demo_vuln_app/vuln_app.js", "start_line": 30},
                "message": {"text": "Untrusted input in exec()"},
            },
            "html_url": "https://github.com/example/repo/security/code-scanning/1",
        },
        {
            "rule": {"id": "js/eval-call", "severity": "warning", "description": "Unsafe eval usage"},
            "most_recent_instance": {
                "location": {"path": "demo_vuln_app/vuln_app.js", "start_line": 45},
                "message": {"text": "eval() with user input"},
            },
            "html_url": "https://github.com/example/repo/security/code-scanning/2",
        },
        {
            "rule": {"id": "py/sql-injection", "severity": "error", "description": "SQL injection vulnerability"},
            "most_recent_instance": {
                "location": {"path": "demo_vuln_app/vuln_app.py", "start_line": 60},
                "message": {"text": "String concatenation in SQL"},
            },
            "html_url": "https://github.com/example/repo/security/code-scanning/3",
        },
    ]


# =============================================================================
# Config Loading Tests
# =============================================================================

class TestLoadConfig:
    """Tests for load_config()."""

    def test_loads_valid_config(self, tmp_path):
        """Config file is parsed correctly and returns expected keys."""
        config_data = {
            "severity_mapping": {"error": "P0", "warning": "P1", "note": "P2"},
            "allowlist": ["rule-a"],
            "ignore_paths": ["test/**"],
        }
        config_file = tmp_path / "config.yml"
        config_file.write_text(yaml.dump(config_data))

        result = load_config(str(config_file))

        assert result["severity_mapping"]["error"] == "P0"
        assert result["allowlist"] == ["rule-a"]
        assert result["ignore_paths"] == ["test/**"]

    def test_missing_config_uses_defaults(self, tmp_path):
        """Missing config file falls back to sensible defaults."""
        result = load_config(str(tmp_path / "nonexistent.yml"))

        assert "severity_mapping" in result
        assert result["severity_mapping"]["error"] == "Critical"
        assert result["allowlist"] == []
        assert result["ignore_paths"] == []

    def test_empty_config_uses_defaults(self, tmp_path):
        """Empty YAML file still returns default structure."""
        config_file = tmp_path / "empty.yml"
        config_file.write_text("")

        result = load_config(str(config_file))

        assert result["severity_mapping"]["warning"] == "High"


# =============================================================================
# Severity Mapping Tests
# =============================================================================

class TestMapSeverity:
    """Tests for map_severity()."""

    def test_error_maps_to_critical(self, sample_config):
        assert map_severity("error", sample_config) == "Critical"

    def test_warning_maps_to_high(self, sample_config):
        assert map_severity("warning", sample_config) == "High"

    def test_note_maps_to_low(self, sample_config):
        assert map_severity("note", sample_config) == "Low"

    def test_unknown_severity_returns_unknown(self, sample_config):
        assert map_severity("info", sample_config) == "Unknown"

    def test_empty_string_returns_unknown(self, sample_config):
        assert map_severity("", sample_config) == "Unknown"

    def test_custom_mapping(self):
        """Custom severity mapping overrides defaults."""
        config = {"severity_mapping": {"error": "P0", "warning": "P1"}}
        assert map_severity("error", config) == "P0"
        assert map_severity("warning", config) == "P1"


# =============================================================================
# Deduplication Tests
# =============================================================================

class TestDeduplicateAlerts:
    """Tests for deduplicate_alerts()."""

    def test_removes_exact_duplicates(self):
        """Alerts with same (rule_id, file, line) are deduplicated."""
        alerts = [
            {
                "rule": {"id": "js/eval-call"},
                "most_recent_instance": {
                    "location": {"path": "app.js", "start_line": 10}
                },
            },
            {
                "rule": {"id": "js/eval-call"},
                "most_recent_instance": {
                    "location": {"path": "app.js", "start_line": 10}
                },
            },
        ]
        result = deduplicate_alerts(alerts)
        assert len(result) == 1

    def test_keeps_different_lines(self):
        """Same rule in same file but different lines are kept."""
        alerts = [
            {
                "rule": {"id": "js/eval-call"},
                "most_recent_instance": {
                    "location": {"path": "app.js", "start_line": 10}
                },
            },
            {
                "rule": {"id": "js/eval-call"},
                "most_recent_instance": {
                    "location": {"path": "app.js", "start_line": 20}
                },
            },
        ]
        result = deduplicate_alerts(alerts)
        assert len(result) == 2

    def test_keeps_different_files(self):
        """Same rule on same line but different files are kept."""
        alerts = [
            {
                "rule": {"id": "js/eval-call"},
                "most_recent_instance": {
                    "location": {"path": "a.js", "start_line": 10}
                },
            },
            {
                "rule": {"id": "js/eval-call"},
                "most_recent_instance": {
                    "location": {"path": "b.js", "start_line": 10}
                },
            },
        ]
        result = deduplicate_alerts(alerts)
        assert len(result) == 2

    def test_empty_list(self):
        """Empty input returns empty output."""
        assert deduplicate_alerts([]) == []

    def test_preserves_first_occurrence(self):
        """When deduplicating, the first occurrence is kept."""
        alerts = [
            {
                "rule": {"id": "r1"},
                "most_recent_instance": {
                    "location": {"path": "f.js", "start_line": 1}
                },
                "html_url": "first",
            },
            {
                "rule": {"id": "r1"},
                "most_recent_instance": {
                    "location": {"path": "f.js", "start_line": 1}
                },
                "html_url": "second",
            },
        ]
        result = deduplicate_alerts(alerts)
        assert result[0]["html_url"] == "first"


# =============================================================================
# Filtering Tests
# =============================================================================

class TestFilterAlerts:
    """Tests for filter_alerts()."""

    def test_filters_allowlisted_rules(self, sample_config):
        """Alerts with allowlisted rule IDs are removed."""
        alerts = [
            {
                "rule": {"id": "js/test-only-rule"},
                "most_recent_instance": {
                    "location": {"path": "src/app.js", "start_line": 5}
                },
            },
            {
                "rule": {"id": "js/command-line-injection"},
                "most_recent_instance": {
                    "location": {"path": "src/app.js", "start_line": 10}
                },
            },
        ]
        result = filter_alerts(alerts, sample_config)
        assert len(result) == 1
        assert result[0]["rule"]["id"] == "js/command-line-injection"

    def test_filters_ignored_paths(self, sample_config):
        """Alerts in ignored paths are removed."""
        alerts = [
            {
                "rule": {"id": "js/eval-call"},
                "most_recent_instance": {
                    "location": {"path": "node_modules/pkg/index.js", "start_line": 1}
                },
            },
            {
                "rule": {"id": "js/eval-call"},
                "most_recent_instance": {
                    "location": {"path": "src/app.js", "start_line": 5}
                },
            },
        ]
        result = filter_alerts(alerts, sample_config)
        assert len(result) == 1
        assert result[0]["most_recent_instance"]["location"]["path"] == "src/app.js"

    def test_no_filters_keeps_all(self):
        """With empty allowlist and ignore_paths, all alerts pass through."""
        config = {"allowlist": [], "ignore_paths": []}
        alerts = [
            {
                "rule": {"id": "r1"},
                "most_recent_instance": {
                    "location": {"path": "a.js", "start_line": 1}
                },
            },
        ]
        result = filter_alerts(alerts, config)
        assert len(result) == 1

    def test_vendor_path_filtered(self, sample_config):
        """Vendor paths are also filtered out."""
        alerts = [
            {
                "rule": {"id": "r1"},
                "most_recent_instance": {
                    "location": {"path": "vendor/lib/thing.py", "start_line": 1}
                },
            },
        ]
        result = filter_alerts(alerts, sample_config)
        assert len(result) == 0


# =============================================================================
# Markdown Generation Tests
# =============================================================================

class TestGenerateMarkdownSummary:
    """Tests for generate_markdown_summary()."""

    def test_zero_alerts_message(self, sample_config):
        """Empty alert list produces the 'no alerts' message."""
        md = generate_markdown_summary([], sample_config)
        assert "No CodeQL alerts detected" in md
        assert "✅" in md

    def test_contains_table_headers(self, sample_config, sample_alerts):
        """Generated Markdown contains the findings table headers."""
        md = generate_markdown_summary(sample_alerts, sample_config)
        assert "| # | Rule ID | Priority | File | Line | Description | Link |" in md

    def test_alert_count_in_header(self, sample_config, sample_alerts):
        """Header reports the correct number of alerts."""
        md = generate_markdown_summary(sample_alerts, sample_config)
        assert "3 alert(s) found" in md

    def test_rule_ids_present(self, sample_config, sample_alerts):
        """Each alert's rule ID appears in the output."""
        md = generate_markdown_summary(sample_alerts, sample_config)
        assert "js/command-line-injection" in md
        assert "js/eval-call" in md
        assert "py/sql-injection" in md

    def test_severity_mapped_to_priority(self, sample_config, sample_alerts):
        """Severity labels are mapped to priority labels (not raw severity)."""
        md = generate_markdown_summary(sample_alerts, sample_config)
        assert "**Critical**" in md
        assert "**High**" in md

    def test_next_actions_checklist(self, sample_config, sample_alerts):
        """Suggested next actions checklist is present."""
        md = generate_markdown_summary(sample_alerts, sample_config)
        assert "Suggested Next Actions" in md
        assert "- [ ]" in md

    def test_view_links_present(self, sample_config, sample_alerts):
        """Each row contains a [View] link."""
        md = generate_markdown_summary(sample_alerts, sample_config)
        assert "[View](" in md

    def test_single_alert(self, sample_config):
        """Works correctly with a single alert."""
        single = [
            {
                "rule": {"id": "r1", "severity": "note", "description": "Test"},
                "most_recent_instance": {
                    "location": {"path": "f.py", "start_line": 1},
                    "message": {"text": "msg"},
                },
                "html_url": "https://example.com/1",
            }
        ]
        md = generate_markdown_summary(single, sample_config)
        assert "1 alert(s) found" in md
        assert "`r1`" in md


# =============================================================================
# Write Summary Tests
# =============================================================================

class TestWriteSummary:
    """Tests for write_summary()."""

    def test_creates_file(self, tmp_path):
        """Summary file is created in the specified directory."""
        out_path = write_summary("# Test", str(tmp_path))
        assert os.path.exists(out_path)
        assert Path(out_path).read_text() == "# Test"

    def test_creates_directory(self, tmp_path):
        """Output directory is created if it does not exist."""
        new_dir = tmp_path / "subdir" / "artifacts"
        out_path = write_summary("content", str(new_dir))
        assert os.path.exists(out_path)

    def test_overwrites_existing(self, tmp_path):
        """Existing summary file is overwritten."""
        write_summary("first", str(tmp_path))
        out_path = write_summary("second", str(tmp_path))
        assert Path(out_path).read_text() == "second"
