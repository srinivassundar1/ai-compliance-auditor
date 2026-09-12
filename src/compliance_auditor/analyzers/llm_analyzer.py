"""LLM-based semantic compliance analyzer using OpenAI."""

from __future__ import annotations

import json
import os

from compliance_auditor.analyzers.base import BaseAnalyzer
from compliance_auditor.models import Finding, Framework, Severity

SYSTEM_PROMPT = """You are a senior security and compliance auditor. Analyze the provided source code
for compliance violations against the specified frameworks.

For each finding, return a JSON array of objects with these fields:
- rule_id: A unique identifier (e.g., "LLM-NIST-001")
- severity: One of "critical", "high", "medium", "low"
- line_number: The approximate line number (integer or null)
- description: What the issue is
- remediation: How to fix it
- framework: "nist", "hipaa", or "soc2"
- control_id: The specific control (e.g., "AC-2", "164.312(a)(1)", "CC6.1")
- owasp_category: OWASP Top 10 2021 category if applicable, else null

Return ONLY a JSON array. No markdown, no explanation. If no issues found, return [].
"""


def _build_user_prompt(file_path: str, content: str, frameworks: list[Framework]) -> str:
    fw_names = ", ".join(fw.value.upper() for fw in frameworks)
    # Truncate very large files to stay within token limits
    truncated = content[:8000] if len(content) > 8000 else content
    return (
        f"Analyze this file for {fw_names} compliance violations.\n\n"
        f"File: {file_path}\n"
        f"```\n{truncated}\n```"
    )


class LLMAnalyzer(BaseAnalyzer):
    """Uses OpenAI to perform semantic compliance analysis."""

    def __init__(self, frameworks: list[Framework] | None = None, model: str = "gpt-4o-mini"):
        self.frameworks = frameworks or list(Framework)
        self.model = model
        self._client = None

    @property
    def client(self):
        if self._client is None:
            try:
                from openai import OpenAI
                self._client = OpenAI(api_key=os.environ.get("OPENAI_API_KEY"))
            except ImportError:
                raise RuntimeError("openai package required for LLM analysis: pip install openai")
        return self._client

    def analyze(self, file_path: str, content: str) -> list[Finding]:
        if not os.environ.get("OPENAI_API_KEY"):
            return []  # Skip LLM analysis if no API key

        try:
            response = self.client.chat.completions.create(
                model=self.model,
                temperature=0.1,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": _build_user_prompt(file_path, content, self.frameworks)},
                ],
            )
            raw = response.choices[0].message.content.strip()
            # Strip markdown code fences if present
            if raw.startswith("```"):
                raw = raw.split("\n", 1)[1].rsplit("```", 1)[0]
            return self._parse_response(raw, file_path)
        except Exception:  # noqa: BLE001 - gracefully degrade if the LLM call fails
            return []

    def _parse_response(self, raw: str, file_path: str) -> list[Finding]:
        try:
            items = json.loads(raw)
        except json.JSONDecodeError:
            return []

        findings: list[Finding] = []
        for item in items:
            try:
                findings.append(
                    Finding(
                        rule_id=item.get("rule_id", "LLM-UNKNOWN"),
                        severity=Severity(item.get("severity", "medium")),
                        file_path=file_path,
                        line_number=item.get("line_number"),
                        description=item.get("description", ""),
                        remediation=item.get("remediation", ""),
                        framework=Framework(item.get("framework", "nist")),
                        control_id=item.get("control_id", ""),
                        owasp_category=item.get("owasp_category"),
                        source="llm",
                    )
                )
            except (ValueError, KeyError):
                continue
        return findings

    def supported_frameworks(self) -> list[Framework]:
        return self.frameworks
