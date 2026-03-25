"""Tests for the pattern-based compliance analyzer."""

import pytest

from compliance_auditor.analyzers.patterns import PatternAnalyzer
from compliance_auditor.models import Framework, Severity


@pytest.fixture
def nist_analyzer():
    return PatternAnalyzer([Framework.NIST])


@pytest.fixture
def all_analyzer():
    return PatternAnalyzer([Framework.NIST, Framework.HIPAA, Framework.SOC2])


class TestPatternAnalyzer:
    def test_detects_hardcoded_password(self, nist_analyzer):
        code = 'password = "SuperSecret123!"'
        findings = nist_analyzer.analyze("config.py", code)
        assert len(findings) >= 1
        assert findings[0].severity == Severity.CRITICAL
        assert findings[0].control_id == "AC-2"

    def test_detects_http_url(self, nist_analyzer):
        code = 'API_URL = "http://api.example.com/data"'
        findings = nist_analyzer.analyze("settings.py", code)
        assert any(f.rule_id == "NIST-SC-001" for f in findings)

    def test_ignores_localhost_http(self, nist_analyzer):
        code = 'DEV_URL = "http://localhost:8080"'
        findings = nist_analyzer.analyze("dev.py", code)
        assert not any(f.rule_id == "NIST-SC-001" for f in findings)

    def test_detects_weak_hash(self, nist_analyzer):
        code = "digest = MD5(data)"
        findings = nist_analyzer.analyze("crypto.py", code)
        assert any(f.rule_id == "NIST-SC-002" for f in findings)

    def test_detects_ssl_verify_false(self, nist_analyzer):
        code = "requests.get(url, verify=False)"
        findings = nist_analyzer.analyze("client.py", code)
        assert any(f.severity == Severity.CRITICAL for f in findings)

    def test_detects_bare_except(self, nist_analyzer):
        code = "except: pass"
        findings = nist_analyzer.analyze("handler.py", code)
        assert any(f.rule_id == "NIST-AU-001" for f in findings)

    def test_detects_phi_fields(self, all_analyzer):
        code = "patient_id = get_patient()"
        findings = all_analyzer.analyze("models.py", code)
        assert any(f.framework == Framework.HIPAA for f in findings)

    def test_detects_eval(self, all_analyzer):
        code = "result = eval(user_input)"
        findings = all_analyzer.analyze("handler.py", code)
        assert any(f.rule_id == "SOC2-CC7-001" for f in findings)

    def test_detects_admin_flag(self, all_analyzer):
        code = "admin = true"
        findings = all_analyzer.analyze("config.yaml", code)
        assert any(f.rule_id == "SOC2-CC6-002" for f in findings)

    def test_clean_file_no_findings(self, all_analyzer):
        code = """
def add(a: int, b: int) -> int:
    return a + b
"""
        findings = all_analyzer.analyze("math.py", code)
        assert len(findings) == 0

    def test_line_numbers_correct(self, nist_analyzer):
        code = "line1\nline2\npassword = 'secret123'\nline4"
        findings = nist_analyzer.analyze("test.py", code)
        assert findings[0].line_number == 3

    def test_snippet_included(self, nist_analyzer):
        code = 'api_key = "AKIAIOSFODNN7EXAMPLE"'
        findings = nist_analyzer.analyze("env.py", code)
        assert findings[0].snippet is not None
        assert "AKIA" in findings[0].snippet


class TestScannerIntegration:
    def test_scan_files_returns_tuples(self, tmp_path):
        test_file = tmp_path / "test.py"
        test_file.write_text('password = "test123456"')

        from compliance_auditor.scanner import scan_files
        files = scan_files(str(tmp_path))
        assert len(files) == 1
        assert files[0][0] == "test.py"

    def test_scan_skips_git_dir(self, tmp_path):
        git_dir = tmp_path / ".git"
        git_dir.mkdir()
        (git_dir / "config").write_text("secret")

        from compliance_auditor.scanner import scan_files
        files = scan_files(str(tmp_path))
        assert len(files) == 0
