"""
Command-line interface for VulnScan.

Provides a CLI tool for scanning Python codebases for security vulnerabilities.
"""

import json
import sys
from pathlib import Path
from typing import List, Optional

from rich.console import Console
from rich.table import Table
from rich import print as rprint
from rich.panel import Panel
from rich.text import Text

from .engine import VulnScanEngine
from .rules import Finding


class VulnScanCLI:
    """Command-line interface for VulnScan."""
    
    def __init__(self):
        self.console = Console()
        self.engine = VulnScanEngine()
    
    def scan(self, path: str, output_format: str = "table", fail_on_findings: bool = False) -> int:
        """
        Scan a path for vulnerabilities.
        
        Args:
            path: Path to scan (file or directory)
            output_format: Output format ("table" or "json")
            fail_on_findings: Exit with code 1 if findings are detected
            
        Returns:
            Exit code (0 for success, 1 for failure)
        """
        scan_path = Path(path)
        
        if not scan_path.exists():
            self.console.print(f"[red]Error: Path does not exist: {path}[/red]")
            return 1
        
        # Collect all findings
        findings = []
        
        if scan_path.is_file():
            if scan_path.suffix != '.py':
                self.console.print(f"[yellow]Warning: {path} is not a Python file[/yellow]")
                return 0
            findings = list(self.engine.scan_file(scan_path))
        else:
            findings = list(self.engine.scan_directory(scan_path))
        
        # Store findings in engine for summary
        self.engine.findings = findings
        
        # Output results
        if output_format == "json":
            self._output_json(findings)
        else:
            self._output_table(findings)
        
        # Check if we should fail on findings
        if fail_on_findings and findings:
            # Filter out INFO and ERROR severity findings for failure check
            critical_findings = [f for f in findings if f.severity in ["LOW", "MEDIUM", "HIGH"]]
            if critical_findings:
                return 1
        
        return 0
    
    def _output_table(self, findings: List[Finding]) -> None:
        """Output findings in a pretty table format."""
        if not findings:
            self.console.print("[green]✅ No vulnerabilities found![/green]")
            return
        
        # Create summary panel
        summary = self.engine.get_summary()
        summary_text = f"Scanned {summary['total_files']} files, found {summary['total_findings']} issues"
        self.console.print(Panel(summary_text, title="Scan Summary", border_style="blue"))
        
        # Create findings table
        table = Table(title="Vulnerability Findings")
        table.add_column("File", style="cyan", no_wrap=True)
        table.add_column("Line", style="magenta", justify="right")
        table.add_column("Rule", style="yellow", no_wrap=True)
        table.add_column("Severity", style="red")
        table.add_column("Message", style="white")
        
        # Group findings by file for better organization
        findings_by_file = {}
        for finding in findings:
            if finding.file_path not in findings_by_file:
                findings_by_file[finding.file_path] = []
            findings_by_file[finding.file_path].append(finding)
        
        # Add findings to table
        for file_path, file_findings in sorted(findings_by_file.items()):
            for finding in sorted(file_findings, key=lambda f: f.line):
                # Color code severity
                severity_color = {
                    "LOW": "yellow",
                    "MEDIUM": "orange1",
                    "HIGH": "red",
                    "ERROR": "red",
                    "INFO": "blue"
                }.get(finding.severity, "white")
                
                # Truncate file path for display
                display_path = Path(finding.file_path).name
                if len(finding.file_path) > 50:
                    display_path = "..." + finding.file_path[-47:]
                
                table.add_row(
                    display_path,
                    str(finding.line),
                    finding.rule_id,
                    f"[{severity_color}]{finding.severity}[/{severity_color}]",
                    finding.message
                )
        
        self.console.print(table)
        
        # Print summary by severity
        if summary['by_severity']:
            self.console.print("\n[bold]Summary by Severity:[/bold]")
            for severity, count in sorted(summary['by_severity'].items()):
                color = {
                    "LOW": "yellow",
                    "MEDIUM": "orange1", 
                    "HIGH": "red",
                    "ERROR": "red",
                    "INFO": "blue"
                }.get(severity, "white")
                self.console.print(f"  [{color}]{severity}: {count}[/{color}]")
    
    def _output_json(self, findings: List[Finding]) -> None:
        """Output findings in JSON format."""
        output = {
            "summary": self.engine.get_summary(),
            "findings": [finding.to_dict() for finding in findings]
        }
        
        print(json.dumps(output, indent=2))


def main():
    """Main entry point for the CLI."""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="VulnScan - A lightweight static vulnerability scanner for Python codebases",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  vulnscan .                    # Scan current directory
  vulnscan src/                 # Scan src directory
  vulnscan file.py             # Scan single file
  vulnscan . --format json     # Output in JSON format
  vulnscan . --fail-on-findings # Exit with code 1 if vulnerabilities found
        """
    )
    
    parser.add_argument(
        "path",
        help="Path to scan (file or directory)"
    )
    
    parser.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
        help="Output format (default: table)"
    )
    
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with code 1 if any vulnerabilities are found"
    )
    
    args = parser.parse_args()
    
    # Create CLI instance and run scan
    cli = VulnScanCLI()
    exit_code = cli.scan(
        path=args.path,
        output_format=args.format,
        fail_on_findings=args.fail_on_findings
    )
    
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
