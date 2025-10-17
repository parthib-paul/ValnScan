"""
Unit tests for vulnerability detection rules.
"""

import ast
import pytest
from pathlib import Path

from vulnscan.rules import (
    V001_ShellInjection, V002_CodeExecution, V003_UnsafeYamlLoad,
    V004_HardcodedSecrets, V005_SqlInjection, Finding
)


def _test_rule_on_code(rule, code):
    """Helper function to test a rule on code."""
    tree = ast.parse(code)
    findings = []
    for node in ast.walk(tree):
        findings.extend(rule.check(node, {}))
    return findings


class TestV001_ShellInjection:
    """Test V001: Shell injection detection."""
    
    def test_detects_shell_true(self):
        """Test detection of subprocess calls with shell=True."""
        code = "subprocess.run('echo hello', shell=True)"
        rule = V001_ShellInjection()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "V001"
        assert findings[0].severity == "HIGH"
        assert "shell=True" in findings[0].message
    
    def test_detects_subprocess_call(self):
        """Test detection of subprocess.call with shell=True."""
        code = "subprocess.call('ls -la', shell=True)"
        rule = V001_ShellInjection()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "V001"
    
    def test_ignores_shell_false(self):
        """Test that shell=False is not flagged."""
        code = "subprocess.run(['echo', 'hello'], shell=False)"
        rule = V001_ShellInjection()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 0
    
    def test_ignores_no_shell_param(self):
        """Test that calls without shell parameter are not flagged."""
        code = "subprocess.run(['echo', 'hello'])"
        rule = V001_ShellInjection()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 0


class TestV002_CodeExecution:
    """Test V002: Code execution detection."""
    
    def test_detects_eval(self):
        """Test detection of eval() usage."""
        code = "result = eval('2 + 2')"
        rule = V002_CodeExecution()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "V002"
        assert findings[0].severity == "HIGH"
        assert "eval()" in findings[0].message
    
    def test_detects_exec(self):
        """Test detection of exec() usage."""
        code = "exec('print(\"hello\")')"
        rule = V002_CodeExecution()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "V002"
        assert "exec()" in findings[0].message


class TestV003_UnsafeYamlLoad:
    """Test V003: Unsafe YAML load detection."""
    
    def test_detects_yaml_load_without_loader(self):
        """Test detection of yaml.load() without SafeLoader."""
        code = "data = yaml.load(content)"
        rule = V003_UnsafeYamlLoad()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "V003"
        assert findings[0].severity == "MEDIUM"
        assert "yaml.load()" in findings[0].message
    
    def test_detects_yaml_load_with_unsafe_loader(self):
        """Test detection of yaml.load() with unsafe Loader."""
        code = "data = yaml.load(content, Loader=yaml.Loader)"
        rule = V003_UnsafeYamlLoad()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "V003"
    
    def test_ignores_yaml_safe_load(self):
        """Test that yaml.safe_load() is not flagged."""
        code = "data = yaml.safe_load(content)"
        rule = V003_UnsafeYamlLoad()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 0
    
    def test_ignores_yaml_load_with_safe_loader(self):
        """Test that yaml.load() with SafeLoader is not flagged."""
        code = "data = yaml.load(content, Loader=yaml.SafeLoader)"
        rule = V003_UnsafeYamlLoad()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 0


class TestV004_HardcodedSecrets:
    """Test V004: Hardcoded secrets detection."""
    
    def test_detects_password_assignment(self):
        """Test detection of password assignments."""
        code = "password = 'secret123'"
        rule = V004_HardcodedSecrets()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "V004"
        assert findings[0].severity == "HIGH"
        assert "password" in findings[0].message.lower()
    
    def test_detects_api_key_assignment(self):
        """Test detection of api_key assignments."""
        code = "api_key = 'sk-1234567890'"
        rule = V004_HardcodedSecrets()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "V004"
    
    def test_detects_token_assignment(self):
        """Test detection of token assignments."""
        code = "token = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'"
        rule = V004_HardcodedSecrets()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "V004"
    
    def test_ignores_short_strings(self):
        """Test that short strings are not flagged."""
        code = "key = 'ab'"
        rule = V004_HardcodedSecrets()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 0
    
    def test_ignores_non_secret_variables(self):
        """Test that non-secret variables are not flagged."""
        code = "username = 'john_doe'"
        rule = V004_HardcodedSecrets()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 0


class TestV005_SqlInjection:
    """Test V005: SQL injection detection."""
    
    def test_detects_string_concatenation(self):
        """Test detection of string concatenation in SQL."""
        code = """
cursor.execute("SELECT * FROM users WHERE id = " + user_id)
        """
        rule = V005_SqlInjection()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "V005"
        assert findings[0].severity == "HIGH"
        assert "string operations" in findings[0].message
    
    def test_detects_f_string_sql(self):
        """Test detection of f-strings in SQL."""
        code = """
cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")
        """
        rule = V005_SqlInjection()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 1
        assert findings[0].rule_id == "V005"
    
    def test_ignores_parameterized_queries(self):
        """Test that parameterized queries are not flagged."""
        code = """
cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        """
        rule = V005_SqlInjection()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 0
    
    def test_ignores_string_literals(self):
        """Test that string literals are not flagged."""
        code = """
cursor.execute("SELECT * FROM users")
        """
        rule = V005_SqlInjection()
        
        findings = _test_rule_on_code(rule, code)
        assert len(findings) == 0


class TestFinding:
    """Test Finding class."""
    
    def test_finding_creation(self):
        """Test Finding object creation."""
        finding = Finding(
            line=10,
            message="Test message",
            severity="HIGH",
            rule_id="V001",
            file_path="test.py"
        )
        
        assert finding.line == 10
        assert finding.message == "Test message"
        assert finding.severity == "HIGH"
        assert finding.rule_id == "V001"
        assert finding.file_path == "test.py"
    
    def test_finding_to_dict(self):
        """Test Finding to_dict method."""
        finding = Finding(
            line=10,
            message="Test message",
            severity="HIGH",
            rule_id="V001",
            file_path="test.py"
        )
        
        result = finding.to_dict()
        expected = {
            "file": "test.py",
            "line": 10,
            "rule": "V001",
            "severity": "HIGH",
            "message": "Test message"
        }
        
        assert result == expected
