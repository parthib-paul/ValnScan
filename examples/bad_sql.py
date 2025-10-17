"""
Example file demonstrating V005: SQL injection vulnerability.

This file contains SQL queries built with string concatenation or f-strings
which can lead to SQL injection vulnerabilities.
"""

import sqlite3
import psycopg2
from typing import Optional


def search_users_unsafe(user_id: str):
    """Dangerous: SQL query built with string concatenation."""
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # V005: This is vulnerable to SQL injection
    query = "SELECT * FROM users WHERE id = " + user_id
    cursor.execute(query)
    
    # V005: Another vulnerable example
    query = f"SELECT * FROM users WHERE name = '{user_id}'"
    cursor.execute(query)
    
    return cursor.fetchall()


def search_users_unsafe_fstring(name: str, age: int):
    """Dangerous: SQL query built with f-strings."""
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # V005: This is vulnerable to SQL injection
    query = f"SELECT * FROM users WHERE name = '{name}' AND age = {age}"
    cursor.execute(query)
    
    return cursor.fetchall()


def search_users_unsafe_format(name: str):
    """Dangerous: SQL query built with string formatting."""
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # V005: This is vulnerable to SQL injection
    query = "SELECT * FROM users WHERE name = '{}'".format(name)
    cursor.execute(query)
    
    return cursor.fetchall()


def search_users_safe(user_id: str):
    """Safe: Using parameterized queries."""
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # This is safe - using parameterized query
    query = "SELECT * FROM users WHERE id = ?"
    cursor.execute(query, (user_id,))
    
    return cursor.fetchall()


def search_users_safe_named(name: str, age: int):
    """Safe: Using named parameters."""
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # This is safe - using named parameters
    query = "SELECT * FROM users WHERE name = :name AND age = :age"
    cursor.execute(query, {"name": name, "age": age})
    
    return cursor.fetchall()


def complex_query_unsafe(filters: dict):
    """Dangerous: Complex query with string operations."""
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # V005: Building query with string operations
    where_clause = ""
    if filters.get('name'):
        where_clause += f" AND name = '{filters['name']}'"
    if filters.get('age'):
        where_clause += f" AND age = {filters['age']}"
    
    query = "SELECT * FROM users WHERE 1=1" + where_clause
    cursor.execute(query)
    
    return cursor.fetchall()


def complex_query_safe(filters: dict):
    """Safe: Complex query with proper parameterization."""
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # This is safe - building query with proper parameters
    query = "SELECT * FROM users WHERE 1=1"
    params = []
    
    if filters.get('name'):
        query += " AND name = ?"
        params.append(filters['name'])
    if filters.get('age'):
        query += " AND age = ?"
        params.append(filters['age'])
    
    cursor.execute(query, params)
    return cursor.fetchall()


def with_ignore():
    """Example with ignore comment."""
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # vulnscan: ignore V005
    query = "SELECT * FROM users WHERE id = " + "1"
    cursor.execute(query)


def postgresql_example_unsafe(user_id: str):
    """Dangerous: PostgreSQL example with string concatenation."""
    conn = psycopg2.connect("dbname=test user=postgres")
    cursor = conn.cursor()
    
    # V005: This is vulnerable to SQL injection
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    
    return cursor.fetchall()


def postgresql_example_safe(user_id: str):
    """Safe: PostgreSQL example with parameterized query."""
    conn = psycopg2.connect("dbname=test user=postgres")
    cursor = conn.cursor()
    
    # This is safe - using parameterized query
    query = "SELECT * FROM users WHERE id = %s"
    cursor.execute(query, (user_id,))
    
    return cursor.fetchall()


if __name__ == "__main__":
    # These would be dangerous in a real application
    search_users_unsafe("1; DROP TABLE users; --")
    search_users_unsafe_fstring("'; DROP TABLE users; --", 25)
    search_users_safe("1")
    search_users_safe_named("John", 25)
