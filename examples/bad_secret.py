"""
Example file demonstrating V004: Hardcoded secrets vulnerability.

This file contains hardcoded secrets like passwords, API keys, and tokens
which should be stored securely instead.
"""

import os


# V004: Hardcoded secrets - these should be in environment variables
password = "super_secret_password_123"
api_key = "sk-1234567890abcdef"
token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
secret_key = "my_secret_key_here"
private_key = "-----BEGIN PRIVATE KEY-----"
credential = "admin:password123"
auth_token = "Bearer abc123def456"


def connect_to_database():
    """Function with hardcoded database credentials."""
    # V004: Hardcoded database password
    db_password = "db_password_123"
    
    # V004: Hardcoded connection string with credentials
    connection_string = "postgresql://user:password123@localhost/db"
    
    return connection_string


def api_call():
    """Function with hardcoded API credentials."""
    # V004: Hardcoded API key
    api_key = "AIzaSyBvOkBwq1jtO7I8hU9iKl3mN5pQ6rS7tU8"
    
    # V004: Hardcoded authentication token
    auth_header = "Authorization: Bearer sk-1234567890abcdef"
    
    return f"API call with {api_key}"


def safe_alternative():
    """Safe: Using environment variables."""
    # This is safe - using environment variables
    password = os.environ.get('DATABASE_PASSWORD')
    api_key = os.environ.get('API_KEY')
    token = os.environ.get('AUTH_TOKEN')
    
    return password, api_key, token


def with_ignore():
    """Example with ignore comment."""
    # vulnscan: ignore V004
    password = "this_is_ignored"
    
    # This one is not ignored
    api_key = "this_will_be_detected"


# V004: Class attributes with hardcoded secrets
class DatabaseConfig:
    def __init__(self):
        self.password = "hardcoded_password"
        self.api_key = "hardcoded_api_key"
        self.token = "hardcoded_token"


# V004: Dictionary with hardcoded secrets
config = {
    "password": "secret_password",
    "api_key": "secret_api_key",
    "token": "secret_token",
    "private_key": "secret_private_key"
}


if __name__ == "__main__":
    print("This file contains hardcoded secrets that should be detected!")
    connect_to_database()
    api_call()
    safe_alternative()
