# AI Compliance Auditor

> AI-powered codebase scanner that detects security vulnerabilities and compliance gaps against US federal standards (HIPAA, SOC2, NIST 800-53).

[![CI](https://github.com/srinivassundar1/ai-compliance-auditor/actions/workflows/ci.yml/badge.svg)]()
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)]()

## Problem

Organizations handling sensitive data must comply with federal standards like HIPAA (healthcare), SOC2 (technology), and NIST 800-53 (government systems). Manual compliance auditing is slow, expensive, and error-prone. Existing static analysis tools check syntax but miss semantic vulnerabilities — hardcoded secrets in config files, unencrypted data flows, and missing access controls that only contextual AI analysis can detect.

**References:**
- [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final)
- [HIPAA Security Rule](https://www.hhs.gov/hipaa/for-professionals/security/index.html)
- [Executive Order 14179 — Removing Barriers to American Leadership in Artificial Intelligence (Jan 2025)](https://www.whitehouse.gov/presidential-actions/2025/01/removing-barriers-to-american-leadership-in-artificial-intelligence/)

## Solution

This tool scans codebases using a combination of pattern matching and LLM-based contextual analysis to identify compliance violations, map them to specific regulatory controls, and generate actionable remediation reports.

## Quick Start

```bash
pip install ai-compliance-auditor

# Scan a local repository
audit /path/to/your/repo --framework nist hipaa

# Output JSON for CI integration
audit /path/to/your/repo --framework soc2 --format json --output results.json
```

## Features

- **Multi-framework support**: HIPAA, SOC2, NIST 800-53
- **Pattern + AI analysis**: Regex rules catch known patterns; LLM catches semantic issues
- **OWASP Top 10 mapping**: Findings mapped to OWASP categories
- **Multiple output formats**: HTML, JSON, terminal
- **CI-ready**: Exit code reflects finding severity for pipeline integration

## Architecture

```
CLI (click) → Scanner → [Pattern Analyzers + LLM Analyzer] → Findings → Report Generator
                              ↓                    ↓
                        Rule Mappings         OpenAI API
                     (NIST, HIPAA, SOC2)
```

## Standards Coverage

| Framework   | Controls Checked | Reference |
|-------------|-----------------|-----------|
| NIST 800-53 | 15 controls     | SP 800-53 Rev. 5 |
| HIPAA       | 8 safeguards    | 45 CFR Part 164 |
| SOC2        | 10 criteria     | TSC 2017 |

## Related Projects

This is part of a portfolio focused on **AI for US public infrastructure**:
- [infra-anomaly-detector](../infra-anomaly-detector) — ML-based infrastructure monitoring
- [ai-accessibility-validator](../ai-accessibility-validator) — AI-powered Section 508/WCAG compliance

## License

Apache 2.0 — Built for public benefit.
