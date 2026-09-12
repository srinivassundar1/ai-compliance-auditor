"""Tests for report generation."""

import json
from pathlib import Path

from compliance_auditor.models import Finding, Framework, ScanResult, Severity
from compliance_auditor.reports.generator import generate_report


def _make_finding(**overrides) -> Finding:
    defaults = {
        "rule_id": "TEST-001",
        "severity": Severity.HIGH,
        "file_path": "test.py",
        "line_number": 10,
        "description": "Test finding",
        "remediation": "Fix it",
        "framework": Framework.NIST,
        "control_id": "AC-2",
    }
    defaults.update(overrides)
    return Finding(**defaults)


def _make_result(findings: list[Finding] | None = None) -> ScanResult:
    return ScanResult(
        repo_path="/tmp/test-repo",
        files_scanned=5,
        findings=findings or [_make_finding()],
        frameworks=[Framework.NIST],
        duration_seconds=1.5,
    )


class TestJsonReport:
    def test_generates_valid_json(self, tmp_path):
        output = str(tmp_path / "report.json")
        generate_report(_make_result(), output, "json")
        data = json.loads(Path(output).read_text())
        assert data["total_findings"] == 1
        assert data["summary"]["high"] == 1

    def test_empty_findings(self, tmp_path):
        output = str(tmp_path / "report.json")
        result = ScanResult(repo_path="/tmp/test", files_scanned=0, findings=[], frameworks=[])
        generate_report(result, output, "json")
        data = json.loads(Path(output).read_text())
        assert data["total_findings"] == 0


class TestHtmlReport:
    def test_generates_html(self, tmp_path):
        output = str(tmp_path / "report.html")
        generate_report(_make_result(), output, "html")
        html = Path(output).read_text()
        assert "<!DOCTYPE html>" in html
        assert "TEST-001" in html

    def test_includes_severity_colors(self, tmp_path):
        output = str(tmp_path / "report.html")
        findings = [
            _make_finding(severity=Severity.CRITICAL, rule_id="CRIT-1"),
            _make_finding(severity=Severity.LOW, rule_id="LOW-1"),
        ]
        generate_report(_make_result(findings), output, "html")
        html = Path(output).read_text()
        assert "#dc2626" in html  # critical color
        assert "#2563eb" in html  # low color
