"""
Unit tests for the VulnScan engine.
"""

import tempfile
import pytest
from pathlib import Path

from vulnscan.engine import VulnScanEngine
from vulnscan.rules import get_all_rules


class TestVulnScanEngine:
    """Test VulnScanEngine class."""
    
    def test_engine_initialization(self):
        """Test engine initialization with default rules."""
        engine = VulnScanEngine()
        assert len(engine.rules) == 5  # V001-V005
        assert engine.findings == []
    
    def test_engine_initialization_with_custom_rules(self):
        """Test engine initialization with custom rules."""
        from vulnscan.rules import V001_ShellInjection
        custom_rules = [V001_ShellInjection()]
        engine = VulnScanEngine(custom_rules)
        assert len(engine.rules) == 1
        assert engine.rules[0].id == "V001"
    
    def test_scan_file_with_vulnerabilities(self):
        """Test scanning a file with vulnerabilities."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write("""
import subprocess
password = 'secret123'
subprocess.run('echo hello', shell=True)
            """)
            f.flush()
            
            engine = VulnScanEngine()
            findings = list(engine.scan_file(Path(f.name)))
            
            # Should find V001 (shell injection) and V004 (hardcoded secret)
            assert len(findings) >= 2
            
            # Check that we have the expected rule IDs
            rule_ids = {f.rule_id for f in findings}
            assert "V001" in rule_ids
            assert "V004" in rule_ids
            
            Path(f.name).unlink()
    
    def test_scan_file_with_ignore_comments(self):
        """Test scanning a file with ignore comments."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write("""
import subprocess
# vulnscan: ignore V001
subprocess.run('echo hello', shell=True)
password = 'secret123'  # This should still be detected
            """)
            f.flush()
            
            engine = VulnScanEngine()
            findings = list(engine.scan_file(Path(f.name)))
            
            # Should only find V004 (hardcoded secret), not V001
            rule_ids = {f.rule_id for f in findings}
            assert "V001" not in rule_ids
            assert "V004" in rule_ids
            
            Path(f.name).unlink()
    
    def test_scan_file_syntax_error(self):
        """Test scanning a file with syntax errors."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write("""
import subprocess
if True  # Missing colon
    subprocess.run('echo hello', shell=True)
            """)
            f.flush()
            
            engine = VulnScanEngine()
            findings = list(engine.scan_file(Path(f.name)))
            
            # Should find syntax error
            assert len(findings) == 1
            assert findings[0].rule_id == "SYNTAX_ERROR"
            assert "Syntax error" in findings[0].message
            
            Path(f.name).unlink()
    
    def test_scan_directory(self):
        """Test scanning a directory."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            
            # Create a Python file with vulnerabilities
            test_file = temp_path / "test.py"
            test_file.write_text("""
import subprocess
password = 'secret123'
subprocess.run('echo hello', shell=True)
            """)
            
            # Create a non-Python file (should be ignored)
            non_py_file = temp_path / "test.txt"
            non_py_file.write_text("This is not Python code")
            
            engine = VulnScanEngine()
            findings = list(engine.scan_directory(temp_path))
            
            # Should find vulnerabilities from the Python file
            assert len(findings) >= 2
            rule_ids = {f.rule_id for f in findings}
            assert "V001" in rule_ids
            assert "V004" in rule_ids
    
    def test_scan_nonexistent_directory(self):
        """Test scanning a nonexistent directory."""
        engine = VulnScanEngine()
        findings = list(engine.scan_directory(Path("/nonexistent/path")))
        
        assert len(findings) == 1
        assert findings[0].rule_id == "PATH_ERROR"
        assert "does not exist" in findings[0].message
    
    def test_scan_empty_directory(self):
        """Test scanning an empty directory."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            
            engine = VulnScanEngine()
            findings = list(engine.scan_directory(temp_path))
            
            assert len(findings) == 1
            assert findings[0].rule_id == "NO_FILES"
            assert "No Python files found" in findings[0].message
    
    def test_extract_ignore_rules(self):
        """Test extraction of ignore rules from file content."""
        engine = VulnScanEngine()
        
        content = """
# vulnscan: ignore V001, V002
import subprocess
subprocess.run('echo hello', shell=True)
        """
        
        ignore_rules = engine._extract_ignore_rules(content)
        assert 2 in ignore_rules  # Line 2 has the ignore comment
        assert "V001" in ignore_rules[2]
        assert "V002" in ignore_rules[2]
        assert "V003" not in ignore_rules[2]
    
    def test_extract_ignore_rules_multiple_lines(self):
        """Test extraction of ignore rules from multiple lines."""
        engine = VulnScanEngine()
        
        content = """
# vulnscan: ignore V001
import subprocess
# vulnscan: ignore V002
password = 'secret'
        """
        
        ignore_rules = engine._extract_ignore_rules(content)
        assert 2 in ignore_rules  # Line 2 has V001
        assert 4 in ignore_rules  # Line 4 has V002
        assert "V001" in ignore_rules[2]
        assert "V002" in ignore_rules[4]
    
    def test_get_summary(self):
        """Test getting scan summary."""
        engine = VulnScanEngine()
        
        # Test empty summary
        summary = engine.get_summary()
        assert summary["total_files"] == 0
        assert summary["total_findings"] == 0
        assert summary["by_severity"] == {}
        assert summary["by_rule"] == {}
        
        # Test summary with findings
        from vulnscan.rules import Finding
        engine.findings = [
            Finding(1, "Test 1", "HIGH", "V001", "test.py"),
            Finding(2, "Test 2", "MEDIUM", "V002", "test.py"),
            Finding(3, "Test 3", "HIGH", "V001", "test.py"),
        ]
        
        summary = engine.get_summary()
        assert summary["total_files"] == 1
        assert summary["total_findings"] == 3
        assert summary["by_severity"]["HIGH"] == 2
        assert summary["by_severity"]["MEDIUM"] == 1
        assert summary["by_rule"]["V001"] == 2
        assert summary["by_rule"]["V002"] == 1
