"""Abstract base for all compliance analyzers."""

from __future__ import annotations

from abc import ABC, abstractmethod

from compliance_auditor.models import Finding, Framework


class BaseAnalyzer(ABC):
    """All analyzers must implement this interface."""

    @abstractmethod
    def analyze(self, file_path: str, content: str) -> list[Finding]:
        """Analyze a single file and return findings."""
        ...

    @abstractmethod
    def supported_frameworks(self) -> list[Framework]:
        """Return which compliance frameworks this analyzer covers."""
        ...
