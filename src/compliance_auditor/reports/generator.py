"""Report generator — produces HTML, JSON, or terminal output."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from compliance_auditor.models import Finding, ScanResult, Severity

TEMPLATE_DIR = Path(__file__).parent / "templates"


def generate_report(result: ScanResult, output_path: str, fmt: str = "html") -> None:
    """Generate a compliance report in the specified format."""
    if fmt == "json":
        _generate_json(result, output_path)
    elif fmt == "html":
        _generate_html(result, output_path)
    else:
        raise ValueError(f"Unsupported format: {fmt}")


def _generate_json(result: ScanResult, output_path: str) -> None:
    data = {
        "scan_date": datetime.now(timezone.utc).isoformat(),
        "repo_path": result.repo_path,
        "files_scanned": result.files_scanned,
        "total_findings": len(result.findings),
        "summary": {
            "critical": result.critical_count,
            "high": result.high_count,
            "medium": sum(1 for f in result.findings if f.severity == Severity.MEDIUM),
            "low": sum(1 for f in result.findings if f.severity == Severity.LOW),
        },
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "file_path": f.file_path,
                "line_number": f.line_number,
                "description": f.description,
                "remediation": f.remediation,
                "framework": f.framework.value,
                "control_id": f.control_id,
                "owasp_category": f.owasp_category,
                "source": f.source,
                "snippet": f.snippet,
            }
            for f in result.findings
        ],
    }
    Path(output_path).write_text(json.dumps(data, indent=2))


def _severity_color(severity: Severity) -> str:
    return {
        Severity.CRITICAL: "#dc2626",
        Severity.HIGH: "#ea580c",
        Severity.MEDIUM: "#ca8a04",
        Severity.LOW: "#2563eb",
        Severity.INFO: "#6b7280",
    }[severity]


def _generate_html(result: ScanResult, output_path: str) -> None:
    findings_html = ""
    for f in sorted(result.findings, key=lambda x: list(Severity).index(x.severity)):
        color = _severity_color(f.severity)
        snippet_html = f"<pre>{f.snippet}</pre>" if f.snippet else ""
        findings_html += f"""
        <div class="finding" style="border-left: 4px solid {color}; padding: 12px; margin: 8px 0; background: #fafafa;">
            <div style="display: flex; justify-content: space-between;">
                <strong>{f.rule_id}</strong>
                <span style="color: {color}; font-weight: bold;">{f.severity.value.upper()}</span>
            </div>
            <p>{f.description}</p>
            <p><strong>File:</strong> {f.file_path}{f' (line {f.line_number})' if f.line_number else ''}</p>
            <p><strong>Control:</strong> {f.framework.value.upper()} {f.control_id}</p>
            {f'<p><strong>OWASP:</strong> {f.owasp_category}</p>' if f.owasp_category else ''}
            {snippet_html}
            <p style="color: #16a34a;"><strong>Remediation:</strong> {f.remediation}</p>
            <p style="color: #6b7280; font-size: 0.85em;">Source: {f.source}</p>
        </div>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Compliance Audit Report</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 900px; margin: 40px auto; padding: 0 20px; }}
        h1 {{ color: #1e293b; }}
        .summary {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 20px 0; }}
        .summary-card {{ padding: 16px; border-radius: 8px; color: white; text-align: center; }}
        pre {{ background: #f1f5f9; padding: 8px; border-radius: 4px; overflow-x: auto; font-size: 0.85em; }}
    </style>
</head>
<body>
    <h1>🔒 Compliance Audit Report</h1>
    <p><strong>Repository:</strong> {result.repo_path}</p>
    <p><strong>Date:</strong> {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}</p>
    <p><strong>Files Scanned:</strong> {result.files_scanned}</p>
    <p><strong>Scan Duration:</strong> {result.duration_seconds:.1f}s</p>

    <div class="summary">
        <div class="summary-card" style="background: #dc2626;"><h2>{result.critical_count}</h2>Critical</div>
        <div class="summary-card" style="background: #ea580c;"><h2>{result.high_count}</h2>High</div>
        <div class="summary-card" style="background: #ca8a04;"><h2>{sum(1 for f in result.findings if f.severity == Severity.MEDIUM)}</h2>Medium</div>
        <div class="summary-card" style="background: #2563eb;"><h2>{sum(1 for f in result.findings if f.severity == Severity.LOW)}</h2>Low</div>
    </div>

    <h2>Findings ({len(result.findings)} total)</h2>
    {findings_html}

    <hr>
    <p style="color: #6b7280; font-size: 0.85em;">Generated by AI Compliance Auditor v0.1.0</p>
</body>
</html>"""
    Path(output_path).write_text(html)
