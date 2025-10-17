"""
Vulnerability detection rules for VulnScan.

Each rule is a class that implements the check() method to analyze AST nodes
and yield vulnerability findings.
"""

import ast
import re
from typing import Generator, Tuple, Any, Optional


class Finding:
    """Represents a vulnerability finding."""
    
    def __init__(self, line: int, message: str, severity: str, rule_id: str, file_path: str = ""):
        self.line = line
        self.message = message
        self.severity = severity
        self.rule_id = rule_id
        self.file_path = file_path
    
    def to_dict(self) -> dict:
        """Convert finding to dictionary for JSON output."""
        return {
            "file": self.file_path,
            "line": self.line,
            "rule": self.rule_id,
            "severity": self.severity,
            "message": self.message
        }


class BaseRule:
    """Base class for vulnerability detection rules."""
    
    def __init__(self):
        self.id = ""
        self.desc = ""
        self.severity = "LOW"
    
    def check(self, node: ast.AST, ctx: dict) -> Generator[Finding, None, None]:
        """Check a node for vulnerabilities. Override in subclasses."""
        yield from []


class V001_ShellInjection(BaseRule):
    """V001: Detect subprocess calls with shell=True (command injection risk)."""
    
    def __init__(self):
        super().__init__()
        self.id = "V001"
        self.desc = "subprocess calls using shell=True → potential command injection"
        self.severity = "HIGH"
    
    def check(self, node: ast.AST, ctx: dict) -> Generator[Finding, None, None]:
        if isinstance(node, ast.Call):
            # Check for subprocess calls
            if (isinstance(node.func, ast.Attribute) and 
                isinstance(node.func.value, ast.Name) and 
                node.func.value.id == "subprocess"):
                
                # Look for shell=True in keyword arguments
                for keyword in node.keywords:
                    if (keyword.arg == "shell" and 
                        isinstance(keyword.value, ast.Constant) and 
                        keyword.value.value is True):
                        
                        yield Finding(
                            line=node.lineno,
                            message=f"subprocess call with shell=True detected. "
                                   f"Consider using shell=False and pass arguments as a list.",
                            severity=self.severity,
                            rule_id=self.id,
                            file_path=ctx.get("file_path", "")
                        )


class V002_CodeExecution(BaseRule):
    """V002: Detect eval() or exec() usage (code execution risk)."""
    
    def __init__(self):
        super().__init__()
        self.id = "V002"
        self.desc = "eval() or exec() usage → code execution risk"
        self.severity = "HIGH"
    
    def check(self, node: ast.AST, ctx: dict) -> Generator[Finding, None, None]:
        if isinstance(node, ast.Call):
            if (isinstance(node.func, ast.Name) and 
                node.func.id in ["eval", "exec"]):
                
                yield Finding(
                    line=node.lineno,
                    message=f"Use of {node.func.id}() detected. "
                           f"Consider using safer alternatives like ast.literal_eval() for simple cases.",
                    severity=self.severity,
                    rule_id=self.id,
                    file_path=ctx.get("file_path", "")
                )


class V003_UnsafeYamlLoad(BaseRule):
    """V003: Detect yaml.load() without SafeLoader (unsafe deserialization)."""
    
    def __init__(self):
        super().__init__()
        self.id = "V003"
        self.desc = "yaml.load() without SafeLoader → unsafe deserialization"
        self.severity = "MEDIUM"
    
    def check(self, node: ast.AST, ctx: dict) -> Generator[Finding, None, None]:
        if isinstance(node, ast.Call):
            # Check for yaml.load() calls
            if (isinstance(node.func, ast.Attribute) and 
                isinstance(node.func.value, ast.Name) and 
                node.func.value.id == "yaml" and 
                node.func.attr == "load"):
                
                # Check if SafeLoader is used
                has_safe_loader = False
                for keyword in node.keywords:
                    if (keyword.arg == "Loader" and 
                        isinstance(keyword.value, ast.Attribute) and
                        isinstance(keyword.value.value, ast.Name) and
                        keyword.value.value.id == "yaml" and
                        keyword.value.attr == "SafeLoader"):
                        has_safe_loader = True
                        break
                
                if not has_safe_loader:
                    yield Finding(
                        line=node.lineno,
                        message="yaml.load() without SafeLoader detected. "
                               "Use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader).",
                        severity=self.severity,
                        rule_id=self.id,
                        file_path=ctx.get("file_path", "")
                    )


class V004_HardcodedSecrets(BaseRule):
    """V004: Detect hard-coded secrets (password, api_key, token, etc.)."""
    
    def __init__(self):
        super().__init__()
        self.id = "V004"
        self.desc = "Hard-coded secrets → detect assignments like password, api_key, token, etc."
        self.severity = "HIGH"
    
    def check(self, node: ast.AST, ctx: dict) -> Generator[Finding, None, None]:
        # Pattern for secret-like variable names
        secret_patterns = [
            r'password', r'passwd', r'pwd',
            r'api_key', r'apikey', r'api_key',
            r'token', r'secret', r'key',
            r'credential', r'auth', r'private'
        ]
        
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    var_name = target.id.lower()
                    for pattern in secret_patterns:
                        if re.search(pattern, var_name):
                            # Check if the value looks like a hardcoded string
                            if (isinstance(node.value, ast.Constant) and 
                                isinstance(node.value.value, str) and 
                                len(node.value.value) > 3):
                                
                                yield Finding(
                                    line=node.lineno,
                                    message=f"Potential hardcoded secret detected: '{target.id}'. "
                                           f"Consider using environment variables or secure configuration.",
                                    severity=self.severity,
                                    rule_id=self.id,
                                    file_path=ctx.get("file_path", "")
                                )
                                break


class V005_SqlInjection(BaseRule):
    """V005: Detect SQL queries built via string concatenation or f-strings in .execute() calls."""
    
    def __init__(self):
        super().__init__()
        self.id = "V005"
        self.desc = "SQL queries built via string concatenation or f-strings in .execute() calls → SQL injection risk"
        self.severity = "HIGH"
    
    def check(self, node: ast.AST, ctx: dict) -> Generator[Finding, None, None]:
        if isinstance(node, ast.Call):
            # Check for .execute() calls
            if (isinstance(node.func, ast.Attribute) and 
                node.func.attr == "execute"):
                
                if node.args and isinstance(node.args[0], ast.Constant):
                    # Direct string literal - this is actually safe
                    return
                
                # Check for string concatenation or f-strings
                if node.args and self._has_string_operations(node.args[0]):
                    yield Finding(
                        line=node.lineno,
                        message="SQL query built with string operations detected. "
                               "Use parameterized queries to prevent SQL injection.",
                        severity=self.severity,
                        rule_id=self.id,
                        file_path=ctx.get("file_path", "")
                    )
        
        # Also check for variable assignments that build SQL queries
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    # Check if this looks like a SQL query variable
                    var_name = target.id.lower()
                    if any(keyword in var_name for keyword in ['query', 'sql', 'stmt', 'statement']):
                        if self._has_string_operations(node.value):
                            yield Finding(
                                line=node.lineno,
                                message="SQL query built with string operations detected. "
                                       "Use parameterized queries to prevent SQL injection.",
                                severity=self.severity,
                                rule_id=self.id,
                                file_path=ctx.get("file_path", "")
                            )
    
    def _has_string_operations(self, node: ast.AST) -> bool:
        """Check if a node contains string concatenation or f-strings."""
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            # String concatenation
            return True
        elif isinstance(node, ast.JoinedStr):
            # f-string
            return True
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            # String formatting methods
            if node.func.attr in ['format', 'replace', 'join']:
                return True
        
        # Recursively check child nodes
        for child in ast.iter_child_nodes(node):
            if self._has_string_operations(child):
                return True
        
        return False


def get_all_rules() -> list[BaseRule]:
    """Return all available vulnerability detection rules."""
    return [
        V001_ShellInjection(),
        V002_CodeExecution(),
        V003_UnsafeYamlLoad(),
        V004_HardcodedSecrets(),
        V005_SqlInjection(),
    ]
