"""
Core vulnerability scanning engine using AST analysis.

This module provides the main scanning functionality that walks through
Python files, parses them into AST, and applies vulnerability detection rules.
"""

import ast
import os
from pathlib import Path
from typing import Generator, List, Dict, Any
from .rules import BaseRule, Finding, get_all_rules


class VulnScanEngine:
    """Main vulnerability scanning engine."""
    
    def __init__(self, rules: List[BaseRule] = None):
        """Initialize the scanner with optional custom rules."""
        self.rules = rules or get_all_rules()
        self.findings: List[Finding] = []
    
    def scan_file(self, file_path: Path) -> Generator[Finding, None, None]:
        """
        Scan a single Python file for vulnerabilities.
        
        Args:
            file_path: Path to the Python file to scan
            
        Yields:
            Finding objects for each vulnerability detected
        """
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            # Parse the file into AST
            tree = ast.parse(content, filename=str(file_path))
            
            # Create context for rules
            ctx = {
                'file_path': str(file_path),
                'content': content,
                'tree': tree
            }
            
            # Check for ignore comments
            ignore_rules = self._extract_ignore_rules(content)
            
            # Walk through all nodes in the AST
            for node in ast.walk(tree):
                for rule in self.rules:
                    # Check if this rule is ignored on this specific line or the previous line
                    node_line = getattr(node, 'lineno', 0)
                    is_ignored = False
                    
                    # Check current line and previous line for ignore comments
                    for check_line in [node_line, node_line - 1]:
                        if check_line in ignore_rules and rule.id in ignore_rules[check_line]:
                            is_ignored = True
                            break
                    
                    if is_ignored:
                        continue
                    
                    # Apply rule to the node
                    for finding in rule.check(node, ctx):
                        finding.file_path = str(file_path)
                        yield finding
        
        except SyntaxError as e:
            # Handle syntax errors gracefully
            yield Finding(
                line=e.lineno or 0,
                message=f"Syntax error in file: {e.msg}",
                severity="ERROR",
                rule_id="SYNTAX_ERROR",
                file_path=str(file_path)
            )
        except Exception as e:
            # Handle other parsing errors
            yield Finding(
                line=0,
                message=f"Error parsing file: {str(e)}",
                severity="ERROR",
                rule_id="PARSE_ERROR",
                file_path=str(file_path)
            )
    
    def scan_directory(self, directory: Path) -> Generator[Finding, None, None]:
        """
        Recursively scan a directory for Python files.
        
        Args:
            directory: Path to the directory to scan
            
        Yields:
            Finding objects for each vulnerability detected
        """
        if not directory.exists():
            yield Finding(
                line=0,
                message=f"Directory does not exist: {directory}",
                severity="ERROR",
                rule_id="PATH_ERROR",
                file_path=str(directory)
            )
            return
        
        # Find all Python files recursively
        python_files = list(directory.rglob("*.py"))
        
        if not python_files:
            yield Finding(
                line=0,
                message=f"No Python files found in directory: {directory}",
                severity="INFO",
                rule_id="NO_FILES",
                file_path=str(directory)
            )
            return
        
        # Scan each Python file
        for file_path in python_files:
            yield from self.scan_file(file_path)
    
    def _extract_ignore_rules(self, content: str) -> dict[int, set[str]]:
        """
        Extract ignored rule IDs from inline comments with line numbers.
        
        Looks for comments like: # vulnscan: ignore V001, V002
        
        Args:
            content: File content as string
            
        Returns:
            Dictionary mapping line numbers to sets of rule IDs to ignore
        """
        ignore_rules = {}
        lines = content.split('\n')
        
        for line_num, line in enumerate(lines, 1):
            line = line.strip()
            if line.startswith('#') and 'vulnscan: ignore' in line:
                # Extract rule IDs from the comment
                parts = line.split('vulnscan: ignore')
                if len(parts) > 1:
                    rule_ids = set()
                    for rule_id in parts[1].strip().split(','):
                        rule_id = rule_id.strip()
                        if rule_id:
                            rule_ids.add(rule_id)
                    if rule_ids:
                        ignore_rules[line_num] = rule_ids
        
        return ignore_rules
    
    def get_summary(self) -> Dict[str, Any]:
        """
        Get a summary of scan results.
        
        Returns:
            Dictionary with summary statistics
        """
        if not self.findings:
            return {
                "total_files": 0,
                "total_findings": 0,
                "by_severity": {},
                "by_rule": {}
            }
        
        # Count by severity
        by_severity = {}
        for finding in self.findings:
            by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        
        # Count by rule
        by_rule = {}
        for finding in self.findings:
            by_rule[finding.rule_id] = by_rule.get(finding.rule_id, 0) + 1
        
        # Count unique files
        unique_files = len(set(finding.file_path for finding in self.findings))
        
        return {
            "total_files": unique_files,
            "total_findings": len(self.findings),
            "by_severity": by_severity,
            "by_rule": by_rule
        }
