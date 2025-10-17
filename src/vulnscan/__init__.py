"""
VulnScan - A lightweight static vulnerability scanner for Python codebases.

This package provides AST-based static analysis to detect common security
vulnerabilities in Python code without external dependencies.
"""

__version__ = "1.0.0"
__author__ = "VulnScan Team"

from .engine import VulnScanEngine
from .rules import get_all_rules

__all__ = ["VulnScanEngine", "get_all_rules"]
