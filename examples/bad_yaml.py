"""
Example file demonstrating V003: Unsafe YAML deserialization.

This file contains yaml.load() calls without SafeLoader which can lead to
arbitrary code execution during deserialization.
"""

import yaml
import io


def load_yaml_unsafe(yaml_string):
    """Dangerous: Uses yaml.load() without SafeLoader."""
    # V003: This is vulnerable to code execution
    data = yaml.load(yaml_string)
    return data


def load_yaml_unsafe_with_loader(yaml_string):
    """Dangerous: Uses yaml.load() with unsafe Loader."""
    # V003: This is also vulnerable
    data = yaml.load(yaml_string, Loader=yaml.Loader)
    return data


def load_yaml_safe(yaml_string):
    """Safe: Uses yaml.safe_load()."""
    # This is safe
    data = yaml.safe_load(yaml_string)
    return data


def load_yaml_safe_with_loader(yaml_string):
    """Safe: Uses yaml.load() with SafeLoader."""
    # This is also safe
    data = yaml.load(yaml_string, Loader=yaml.SafeLoader)
    return data


def load_yaml_with_ignore():
    """Example with ignore comment."""
    # vulnscan: ignore V003
    yaml.load("key: value")


def load_from_file_unsafe(filename):
    """Dangerous: Loading from file without SafeLoader."""
    with open(filename, 'r') as f:
        # V003: This is vulnerable
        data = yaml.load(f)
    return data


def load_from_file_safe(filename):
    """Safe: Loading from file with SafeLoader."""
    with open(filename, 'r') as f:
        # This is safe
        data = yaml.safe_load(f)
    return data


if __name__ == "__main__":
    # These would be dangerous in a real application
    malicious_yaml = """
    !!python/object/apply:os.system
    args: ['echo "YAML deserialization attack!"']
    """
    
    load_yaml_unsafe(malicious_yaml)
    load_yaml_safe("key: value")
