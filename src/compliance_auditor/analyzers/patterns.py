"""Pattern-based compliance rules — regex scanning for known vulnerability patterns."""

from __future__ import annotations

import re
from dataclasses import dataclass

from compliance_auditor.analyzers.base import BaseAnalyzer
from compliance_auditor.models import Finding, Framework, Severity


@dataclass
class Rule:
    rule_id: str
    pattern: re.Pattern
    severity: Severity
    description: str
    remediation: str
    framework: Framework
    control_id: str
    owasp_category: str | None = None


# ─── NIST 800-53 Rules ───────────────────────────────────────────────

NIST_RULES = [
    Rule(
        rule_id="NIST-AC-001",
        pattern=re.compile(
            r"""(?:password|passwd|secret|api_key|apikey|token|auth_token)"""
            r"""\s*[=:]\s*['"][^'"]{8,}['"]""",
            re.IGNORECASE,
        ),
        severity=Severity.CRITICAL,
        description="Hardcoded credential detected. Secrets must not be stored in source code.",
        remediation="Use environment variables, AWS Secrets Manager, or a vault service.",
        framework=Framework.NIST,
        control_id="AC-2",
        owasp_category="A07:2021-Identification and Authentication Failures",
    ),
    Rule(
        rule_id="NIST-SC-001",
        pattern=re.compile(r"http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)", re.IGNORECASE),
        severity=Severity.HIGH,
        description="Unencrypted HTTP URL detected. Data in transit must be encrypted.",
        remediation="Use HTTPS for all external communications.",
        framework=Framework.NIST,
        control_id="SC-8",
        owasp_category="A02:2021-Cryptographic Failures",
    ),
    Rule(
        rule_id="NIST-SC-002",
        pattern=re.compile(r"\b(?:MD5|SHA1|sha1|md5)\s*\(", re.IGNORECASE),
        severity=Severity.HIGH,
        description="Weak hashing algorithm detected. MD5 and SHA1 are cryptographically broken.",
        remediation="Use SHA-256 or stronger (SHA-384, SHA-512, bcrypt for passwords).",
        framework=Framework.NIST,
        control_id="SC-13",
        owasp_category="A02:2021-Cryptographic Failures",
    ),
    Rule(
        rule_id="NIST-AU-001",
        pattern=re.compile(r"except\s*:\s*(?:pass|\.\.\.)", re.IGNORECASE),
        severity=Severity.MEDIUM,
        description="Bare except clause silently swallows errors, preventing audit trail.",
        remediation="Catch specific exceptions and log them appropriately.",
        framework=Framework.NIST,
        control_id="AU-2",
        owasp_category="A09:2021-Security Logging and Monitoring Failures",
    ),
    Rule(
        rule_id="NIST-IA-001",
        pattern=re.compile(r"verify\s*=\s*False", re.IGNORECASE),
        severity=Severity.CRITICAL,
        description="SSL/TLS certificate verification disabled.",
        remediation="Always verify SSL certificates. Use trusted CA bundles.",
        framework=Framework.NIST,
        control_id="IA-5",
        owasp_category="A07:2021-Identification and Authentication Failures",
    ),
]

# ─── HIPAA Rules ──────────────────────────────────────────────────────

HIPAA_RULES = [
    Rule(
        rule_id="HIPAA-PHI-001",
        pattern=re.compile(
            r"\b(?:ssn|social_security|date_of_birth|dob|patient_id|medical_record)\b",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        description="Potential PHI (Protected Health Information) field detected in code.",
        remediation="Ensure PHI fields are encrypted at rest and in transit per HIPAA §164.312(a)(1).",
        framework=Framework.HIPAA,
        control_id="164.312(a)(1)",
    ),
    Rule(
        rule_id="HIPAA-LOG-001",
        pattern=re.compile(
            r"""(?:print|console\.log|logger?\.\w+)\s*\(.*"""
            r"""(?:ssn|patient|medical|diagnosis|prescription)""",
            re.IGNORECASE,
        ),
        severity=Severity.CRITICAL,
        description="PHI may be logged in plaintext, violating HIPAA audit requirements.",
        remediation="Never log PHI. Use redaction or tokenization before logging.",
        framework=Framework.HIPAA,
        control_id="164.312(b)",
    ),
    Rule(
        rule_id="HIPAA-ENC-001",
        pattern=re.compile(r"\bDES\b|Blowfish|RC4", re.IGNORECASE),
        severity=Severity.HIGH,
        description="Weak encryption algorithm detected. HIPAA requires strong encryption for PHI.",
        remediation="Use AES-256 or equivalent for encrypting PHI.",
        framework=Framework.HIPAA,
        control_id="164.312(a)(2)(iv)",
    ),
]

# ─── SOC2 Rules ───────────────────────────────────────────────────────

SOC2_RULES = [
    Rule(
        rule_id="SOC2-CC6-001",
        pattern=re.compile(r"TODO.*(?:auth|permission|access|role)", re.IGNORECASE),
        severity=Severity.MEDIUM,
        description="Incomplete access control implementation (TODO found).",
        remediation="Implement access controls before deployment per SOC2 CC6.1.",
        framework=Framework.SOC2,
        control_id="CC6.1",
    ),
    Rule(
        rule_id="SOC2-CC6-002",
        pattern=re.compile(r"(?:admin|root)\s*[=:]\s*(?:true|1|yes)", re.IGNORECASE),
        severity=Severity.HIGH,
        description="Hardcoded admin/root privilege escalation detected.",
        remediation="Use role-based access control (RBAC) with least privilege.",
        framework=Framework.SOC2,
        control_id="CC6.3",
    ),
    Rule(
        rule_id="SOC2-CC7-001",
        pattern=re.compile(r"eval\s*\(|exec\s*\(|os\.system\s*\(", re.IGNORECASE),
        severity=Severity.CRITICAL,
        description="Dynamic code execution detected — potential injection vulnerability.",
        remediation="Avoid eval/exec. Use parameterized queries and safe APIs.",
        framework=Framework.SOC2,
        control_id="CC7.1",
        owasp_category="A03:2021-Injection",
    ),
    Rule(
        rule_id="SOC2-CC8-001",
        pattern=re.compile(r"(?:FIXME|HACK|XXX|TEMP)\b", re.IGNORECASE),
        severity=Severity.LOW,
        description="Technical debt marker found — may indicate incomplete change management.",
        remediation="Resolve technical debt markers before production release.",
        framework=Framework.SOC2,
        control_id="CC8.1",
    ),
]

ALL_RULES: dict[Framework, list[Rule]] = {
    Framework.NIST: NIST_RULES,
    Framework.HIPAA: HIPAA_RULES,
    Framework.SOC2: SOC2_RULES,
}


class PatternAnalyzer(BaseAnalyzer):
    """Regex-based pattern matching analyzer."""

    def __init__(self, frameworks: list[Framework] | None = None):
        self.frameworks = frameworks or list(Framework)
        self.rules: list[Rule] = []
        for fw in self.frameworks:
            self.rules.extend(ALL_RULES.get(fw, []))

    def analyze(self, file_path: str, content: str) -> list[Finding]:
        findings: list[Finding] = []
        lines = content.splitlines()

        for rule in self.rules:
            for line_num, line in enumerate(lines, start=1):
                if rule.pattern.search(line):
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            severity=rule.severity,
                            file_path=file_path,
                            line_number=line_num,
                            description=rule.description,
                            remediation=rule.remediation,
                            framework=rule.framework,
                            control_id=rule.control_id,
                            owasp_category=rule.owasp_category,
                            snippet=line.strip()[:200],
                            source="pattern",
                        )
                    )
        return findings

    def supported_frameworks(self) -> list[Framework]:
        return self.frameworks
