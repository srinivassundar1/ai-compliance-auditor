"""Core data models for compliance findings and scan results."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Framework(str, Enum):
    NIST = "nist"
    HIPAA = "hipaa"
    SOC2 = "soc2"


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    file_path: str
    line_number: int | None
    description: str
    remediation: str
    framework: Framework
    control_id: str  # e.g., NIST AC-2, HIPAA 164.312(a)(1)
    owasp_category: str | None = None  # e.g., A01:2021-Broken Access Control
    snippet: str | None = None
    source: str = "pattern"  # "pattern" or "llm"


@dataclass
class ScanResult:
    repo_path: str
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)
    frameworks: list[Framework] = field(default_factory=list)
    duration_seconds: float = 0.0

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def exit_code(self) -> int:
        """Return non-zero exit code if critical or high findings exist."""
        if self.critical_count > 0:
            return 2
        if self.high_count > 0:
            return 1
        return 0
