"""
Example file demonstrating V002: Code execution vulnerability.

This file contains eval() and exec() usage which can lead to
arbitrary code execution vulnerabilities.
"""

import ast


def dangerous_eval(user_input):
    """Dangerous: Uses eval() with user input."""
    # V002: This is vulnerable to code execution
    result = eval(user_input)
    return result


def dangerous_exec(code_string):
    """Dangerous: Uses exec() with user input."""
    # V002: This is vulnerable to code execution
    exec(code_string)


def safe_alternative(user_input):
    """Safe: Uses ast.literal_eval() for simple expressions."""
    # This is safe for simple literals
    try:
        result = ast.literal_eval(user_input)
        return result
    except ValueError:
        return None


def eval_with_ignore():
    """Example with ignore comment."""
    # vulnscan: ignore V002
    eval("print('This is intentionally ignored')")


def complex_eval_example():
    """More complex eval usage."""
    # V002: Mathematical expressions can still be dangerous
    expression = "2 + 2 * 3"
    result = eval(expression)
    print(f"Result: {result}")
    
    # V002: Even with string formatting
    user_code = "os.system('rm -rf /')"
    exec(user_code)


if __name__ == "__main__":
    # These would be dangerous in a real application
    dangerous_eval("__import__('os').system('ls')")
    dangerous_exec("print('Hello from exec!')")
    safe_alternative("42")
