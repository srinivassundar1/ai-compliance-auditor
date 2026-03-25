"""CLI entry point for the compliance auditor."""

from __future__ import annotations

import sys
import time

import click
from rich.console import Console
from rich.table import Table

from compliance_auditor.analyzers.llm_analyzer import LLMAnalyzer
from compliance_auditor.analyzers.patterns import PatternAnalyzer
from compliance_auditor.models import Framework, ScanResult, Severity
from compliance_auditor.reports.generator import generate_report
from compliance_auditor.scanner import scan_files

console = Console()


@click.command()
@click.argument("repo_path", type=click.Path(exists=True))
@click.option(
    "--framework", "-f",
    multiple=True,
    default=["nist"],
    type=click.Choice(["nist", "hipaa", "soc2"]),
    help="Compliance frameworks to check against.",
)
@click.option("--output", "-o", default=None, help="Output file path.")
@click.option(
    "--format", "fmt",
    default="terminal",
    type=click.Choice(["terminal", "html", "json"]),
    help="Report format.",
)
@click.option("--use-llm/--no-llm", default=False, help="Enable LLM-based semantic analysis.")
@click.option("--model", default="gpt-4o-mini", help="OpenAI model for LLM analysis.")
def main(
    repo_path: str,
    framework: tuple[str, ...],
    output: str | None,
    fmt: str,
    use_llm: bool,
    model: str,
) -> None:
    """Scan a codebase for compliance violations against US federal standards."""
    frameworks = [Framework(f) for f in framework]

    console.print(f"\n[bold]🔒 AI Compliance Auditor[/bold]")
    console.print(f"   Scanning: {repo_path}")
    console.print(f"   Frameworks: {', '.join(f.value.upper() for f in frameworks)}")
    console.print(f"   LLM Analysis: {'enabled' if use_llm else 'disabled'}\n")

    start = time.time()

    # Scan files
    with console.status("Scanning files..."):
        files = scan_files(repo_path)
    console.print(f"   Found {len(files)} scannable files")

    # Run pattern analysis
    pattern_analyzer = PatternAnalyzer(frameworks)
    all_findings = []

    with console.status("Running pattern analysis..."):
        for file_path, content in files:
            all_findings.extend(pattern_analyzer.analyze(file_path, content))
    console.print(f"   Pattern analysis: {len(all_findings)} findings")

    # Run LLM analysis (optional)
    if use_llm:
        llm_analyzer = LLMAnalyzer(frameworks, model=model)
        llm_count = 0
        with console.status("Running LLM analysis..."):
            for file_path, content in files:
                llm_findings = llm_analyzer.analyze(file_path, content)
                all_findings.extend(llm_findings)
                llm_count += len(llm_findings)
        console.print(f"   LLM analysis: {llm_count} additional findings")

    duration = time.time() - start

    result = ScanResult(
        repo_path=repo_path,
        files_scanned=len(files),
        findings=all_findings,
        frameworks=frameworks,
        duration_seconds=duration,
    )

    # Output
    if fmt == "terminal" or output is None and fmt == "terminal":
        _print_terminal(result)
    if output:
        file_fmt = fmt if fmt != "terminal" else "html"
        generate_report(result, output, file_fmt)
        console.print(f"\n   Report saved: {output}")

    console.print(f"\n   Scan completed in {duration:.1f}s")
    sys.exit(result.exit_code)


def _print_terminal(result: ScanResult) -> None:
    """Print findings as a rich table."""
    table = Table(title=f"Findings ({len(result.findings)} total)")
    table.add_column("Severity", style="bold", width=10)
    table.add_column("Rule", width=16)
    table.add_column("File", width=30)
    table.add_column("Line", width=5, justify="right")
    table.add_column("Description", width=50)
    table.add_column("Control", width=12)

    severity_styles = {
        Severity.CRITICAL: "red bold",
        Severity.HIGH: "red",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "blue",
        Severity.INFO: "dim",
    }

    for f in sorted(result.findings, key=lambda x: list(Severity).index(x.severity)):
        style = severity_styles.get(f.severity, "")
        table.add_row(
            f"[{style}]{f.severity.value.upper()}[/{style}]",
            f.rule_id,
            f.file_path,
            str(f.line_number or ""),
            f.description[:80],
            f"{f.framework.value.upper()} {f.control_id}",
        )

    console.print(table)

    # Summary
    console.print(f"\n   [red bold]Critical: {result.critical_count}[/red bold]  "
                  f"[red]High: {result.high_count}[/red]  "
                  f"[yellow]Medium: {sum(1 for f in result.findings if f.severity == Severity.MEDIUM)}[/yellow]  "
                  f"[blue]Low: {sum(1 for f in result.findings if f.severity == Severity.LOW)}[/blue]")


if __name__ == "__main__":
    main()
