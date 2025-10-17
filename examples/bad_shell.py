"""
Example file demonstrating V001: Shell injection vulnerability.

This file contains subprocess calls with shell=True which can lead to
command injection vulnerabilities.
"""

import subprocess
import os


def run_command_unsafe(user_input):
    """Dangerous: Uses shell=True with user input."""
    # V001: This is vulnerable to command injection
    subprocess.run(f"echo {user_input}", shell=True)
    
    # V001: Another vulnerable example
    subprocess.call(f"ls -la {user_input}", shell=True)
    
    # V001: Even with environment variables
    subprocess.run(f"grep {os.environ.get('PATTERN', 'default')} file.txt", shell=True)


def run_command_safe(user_input):
    """Safe: Uses shell=False with proper argument separation."""
    # This is safe - no shell=True
    subprocess.run(["echo", user_input])
    
    # This is also safe
    subprocess.call(["ls", "-la", user_input])


def run_command_with_ignore():
    """Example with ignore comment."""
    # vulnscan: ignore V001
    subprocess.run("echo 'This is intentionally ignored'", shell=True)


if __name__ == "__main__":
    # This would be dangerous in a real application
    user_input = "hello; rm -rf /"
    run_command_unsafe(user_input)
    run_command_safe(user_input)
