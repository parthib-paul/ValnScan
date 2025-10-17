# VulnScan

A lightweight static vulnerability scanner for Python codebases using AST analysis.

## Overview

VulnScan is a pure Python tool that performs static analysis on Python code to detect common security vulnerabilities. It uses Python's built-in AST (Abstract Syntax Tree) module for analysis, requiring no external security tools like Bandit or Semgrep.

## Features

- **5 Core Vulnerability Types**: Detects shell injection, code execution, unsafe YAML deserialization, hardcoded secrets, and SQL injection
- **AST-Based Analysis**: Uses Python's built-in AST module for fast, accurate detection
- **CLI Interface**: Simple command-line tool with pretty table and JSON output
- **Inline Ignore Comments**: Skip specific rules with `# vulnscan: ignore V001` comments
- **Extensible Rules**: Easy to add new vulnerability detection rules
- **CI/CD Ready**: Exit codes and JSON output for integration with CI/CD pipelines

## Installation

```bash
# Install from source
git clone https://github.com/your-org/vulnscan.git
cd vulnscan
pip install -e .

# Or install directly
pip install vulnscan
```

## Usage

### Basic Scanning

```bash
# Scan current directory
vulnscan .

# Scan specific directory
vulnscan src/

# Scan single file
vulnscan file.py
```

### Output Formats

```bash
# Pretty table output (default)
vulnscan . --format table

# JSON output for CI/CD
vulnscan . --format json
```

### CI/CD Integration

```bash
# Fail build if vulnerabilities found
vulnscan . --fail-on-findings

# JSON output for parsing
vulnscan . --format json > results.json
```

## Detected Vulnerabilities

### V001: Shell Injection
Detects `subprocess` calls with `shell=True` that can lead to command injection.

```python
# ❌ Vulnerable
subprocess.run(f"echo {user_input}", shell=True)

# ✅ Safe
subprocess.run(["echo", user_input])
```

### V002: Code Execution
Detects `eval()` and `exec()` usage that can lead to arbitrary code execution.

```python
# ❌ Vulnerable
result = eval(user_input)

# ✅ Safe
result = ast.literal_eval(user_input)
```

### V003: Unsafe YAML Deserialization
Detects `yaml.load()` without `SafeLoader` that can lead to code execution.

```python
# ❌ Vulnerable
data = yaml.load(content)

# ✅ Safe
data = yaml.safe_load(content)
```

### V004: Hardcoded Secrets
Detects hardcoded passwords, API keys, tokens, and other secrets.

```python
# ❌ Vulnerable
password = "secret123"
api_key = "sk-1234567890"

# ✅ Safe
password = os.environ.get('DATABASE_PASSWORD')
api_key = os.environ.get('API_KEY')
```

### V005: SQL Injection
Detects SQL queries built with string concatenation or f-strings.

```python
# ❌ Vulnerable
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")

# ✅ Safe
cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
```

## Ignoring Rules

Use inline comments to ignore specific rules:

```python
# vulnscan: ignore V001
subprocess.run("echo hello", shell=True)

# vulnscan: ignore V001, V002
password = "secret"
result = eval("2 + 2")
```

## Example Output

### Table Format
```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                                Scan Summary                                     │
├─────────────────────────────────────────────────────────────────────────────────┤
│ Scanned 5 files, found 12 issues                                                │
└─────────────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────────────┐
│                            Vulnerability Findings                               │
├─────────────┬──────┬──────┬──────────┬───────────────────────────────────────────┤
│ File        │ Line │ Rule │ Severity │ Message                                 │
├─────────────┼──────┼──────┼──────────┼───────────────────────────────────────────┤
│ bad_shell.py│ 8    │ V001 │ HIGH     │ subprocess call with shell=True detected │
│ bad_eval.py │ 12   │ V002 │ HIGH     │ Use of eval() detected                  │
│ bad_yaml.py │ 15   │ V003 │ MEDIUM   │ yaml.load() without SafeLoader detected  │
└─────────────┴──────┴──────┴──────────┴───────────────────────────────────────────┘
```

### JSON Format
```json
{
  "summary": {
    "total_files": 5,
    "total_findings": 12,
    "by_severity": {
      "HIGH": 8,
      "MEDIUM": 4
    },
    "by_rule": {
      "V001": 3,
      "V002": 2,
      "V003": 2,
      "V004": 3,
      "V005": 2
    }
  },
  "findings": [
    {
      "file": "bad_shell.py",
      "line": 8,
      "rule": "V001",
      "severity": "HIGH",
      "message": "subprocess call with shell=True detected"
    }
  ]
}
```

## Adding New Rules

Create a new rule class inheriting from `BaseRule`:

```python
from vulnscan.rules import BaseRule, Finding

class V006_CustomRule(BaseRule):
    def __init__(self):
        super().__init__()
        self.id = "V006"
        self.desc = "Custom vulnerability description"
        self.severity = "MEDIUM"
    
    def check(self, node: ast.AST, ctx: dict) -> Generator[Finding, None, None]:
        if isinstance(node, ast.Call):
            # Your detection logic here
            if self._is_vulnerable(node):
                yield Finding(
                    line=node.lineno,
                    message="Custom vulnerability detected",
                    severity=self.severity,
                    rule_id=self.id,
                    file_path=ctx.get("file_path", "")
                )
```

## Limitations

- **Python Only**: Only analyzes Python code
- **Static Analysis**: Cannot detect runtime vulnerabilities
- **False Positives**: May flag legitimate code as vulnerable
- **Limited Context**: Does not understand business logic or data flow
- **No Taint Analysis**: Does not track data flow between functions

## Development

### Running Tests
```bash
pytest tests/
```

### Running Examples
```bash
# Scan the example files
vulnscan examples/

# Test specific rules
vulnscan examples/bad_shell.py
```

## License

MIT License - see LICENSE file for details.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Submit a pull request

## Changelog

### v1.0.0
- Initial release
- 5 core vulnerability detection rules
- CLI interface with table and JSON output
- Inline ignore comments
- Comprehensive test suite
