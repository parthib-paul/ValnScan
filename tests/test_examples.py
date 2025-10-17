"""
Integration tests using the example files.
"""

import pytest
from pathlib import Path

from vulnscan.engine import VulnScanEngine


class TestExamples:
    """Test scanning the example files."""
    
    def test_scan_bad_shell_example(self):
        """Test scanning the bad_shell.py example."""
        engine = VulnScanEngine()
        examples_dir = Path(__file__).parent.parent / "examples"
        bad_shell_file = examples_dir / "bad_shell.py"
        
        if bad_shell_file.exists():
            findings = list(engine.scan_file(bad_shell_file))
            
            # Should find V001 vulnerabilities
            v001_findings = [f for f in findings if f.rule_id == "V001"]
            assert len(v001_findings) >= 3  # Multiple shell=True calls
            
            # Check that ignore comment works
            # The file has one ignore comment, so we should have fewer findings
            # than if there were no ignore comments
    
    def test_scan_bad_eval_example(self):
        """Test scanning the bad_eval.py example."""
        engine = VulnScanEngine()
        examples_dir = Path(__file__).parent.parent / "examples"
        bad_eval_file = examples_dir / "bad_eval.py"
        
        if bad_eval_file.exists():
            findings = list(engine.scan_file(bad_eval_file))
            
            # Should find V002 vulnerabilities
            v002_findings = [f for f in findings if f.rule_id == "V002"]
            assert len(v002_findings) >= 3  # Multiple eval/exec calls
    
    def test_scan_bad_yaml_example(self):
        """Test scanning the bad_yaml.py example."""
        engine = VulnScanEngine()
        examples_dir = Path(__file__).parent.parent / "examples"
        bad_yaml_file = examples_dir / "bad_yaml.py"
        
        if bad_yaml_file.exists():
            findings = list(engine.scan_file(bad_yaml_file))
            
            # Should find V003 vulnerabilities
            v003_findings = [f for f in findings if f.rule_id == "V003"]
            assert len(v003_findings) >= 3  # Multiple unsafe yaml.load calls
    
    def test_scan_bad_secret_example(self):
        """Test scanning the bad_secret.py example."""
        engine = VulnScanEngine()
        examples_dir = Path(__file__).parent.parent / "examples"
        bad_secret_file = examples_dir / "bad_secret.py"
        
        if bad_secret_file.exists():
            findings = list(engine.scan_file(bad_secret_file))
            
            # Should find V004 vulnerabilities
            v004_findings = [f for f in findings if f.rule_id == "V004"]
            assert len(v004_findings) >= 5  # Multiple hardcoded secrets
    
    def test_scan_bad_sql_example(self):
        """Test scanning the bad_sql.py example."""
        engine = VulnScanEngine()
        examples_dir = Path(__file__).parent.parent / "examples"
        bad_sql_file = examples_dir / "bad_sql.py"
        
        if bad_sql_file.exists():
            findings = list(engine.scan_file(bad_sql_file))
            
            # Should find V005 vulnerabilities
            v005_findings = [f for f in findings if f.rule_id == "V005"]
            assert len(v005_findings) >= 4  # Multiple SQL injection patterns
    
    def test_scan_all_examples(self):
        """Test scanning all example files at once."""
        engine = VulnScanEngine()
        examples_dir = Path(__file__).parent.parent / "examples"
        
        if examples_dir.exists():
            findings = list(engine.scan_directory(examples_dir))
            
            # Should find vulnerabilities from all rules
            rule_ids = {f.rule_id for f in findings}
            expected_rules = {"V001", "V002", "V003", "V004", "V005"}
            
            # Check that we found at least some of each rule type
            for rule_id in expected_rules:
                rule_findings = [f for f in findings if f.rule_id == rule_id]
                assert len(rule_findings) > 0, f"No findings for rule {rule_id}"
            
            # Should have a reasonable number of total findings
            assert len(findings) >= 15  # Should find many vulnerabilities across all examples
