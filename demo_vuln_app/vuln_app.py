"""
=============================================================================
INTENTIONALLY VULNERABLE Python Application
=============================================================================
WARNING: This file contains INTENTIONAL security vulnerabilities for
demonstration and CodeQL scanning purposes. DO NOT use in production.
=============================================================================
"""

import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse


DB_PATH = ":memory:"


def init_database():
    """Initialize an in-memory SQLite database with sample data."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, email TEXT)"
    )
    cursor.execute(
        "INSERT INTO users (username, email) VALUES ('admin', 'admin@example.com')"
    )
    cursor.execute(
        "INSERT INTO users (username, email) VALUES ('alice', 'alice@example.com')"
    )
    conn.commit()
    return conn


class VulnerableHandler(BaseHTTPRequestHandler):
    """HTTP request handler with intentional security vulnerabilities."""

    db_conn = init_database()

    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)

        if parsed.path == "/search":
            self._handle_search(params)
        elif parsed.path == "/execute":
            self._handle_execute(params)
        elif parsed.path == "/read":
            self._handle_read_file(params)
        else:
            self._send_response(200, "Intentionally Vulnerable Demo App (Python)")

    # -------------------------------------------------------------------------
    # VULNERABILITY 1: SQL Injection
    # CWE-89 — User input concatenated directly into SQL query.
    # CodeQL Rule: py/sql-injection
    # -------------------------------------------------------------------------
    def _handle_search(self, params):
        username = params.get("username", [""])[0]  # Untrusted user input

        # DANGEROUS: String concatenation in SQL query
        query = "SELECT * FROM users WHERE username = '" + username + "'"
        cursor = self.db_conn.cursor()
        cursor.execute(query)
        results = cursor.fetchall()

        self._send_response(200, str(results))

    # -------------------------------------------------------------------------
    # VULNERABILITY 2: Command Injection
    # CWE-78 — User input passed directly to os.system().
    # CodeQL Rule: py/command-line-injection
    # -------------------------------------------------------------------------
    def _handle_execute(self, params):
        cmd = params.get("cmd", ["echo hello"])[0]  # Untrusted user input

        # DANGEROUS: Unsanitized input passed to shell
        os.system(cmd)
        self._send_response(200, f"Executed: {cmd}")

    # -------------------------------------------------------------------------
    # VULNERABILITY 3: Path Traversal
    # CWE-22 — File path constructed from user input without validation.
    # CodeQL Rule: py/path-injection
    # -------------------------------------------------------------------------
    def _handle_read_file(self, params):
        filename = params.get("filename", [""])[0]  # Untrusted user input

        # DANGEROUS: No path validation — allows directory traversal
        filepath = os.path.join("/var/data", filename)
        try:
            with open(filepath, "r") as f:
                content = f.read()
            self._send_response(200, content)
        except FileNotFoundError:
            self._send_response(404, "File not found")

    def _send_response(self, status_code, body):
        self.send_response(status_code)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))


if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", 8080), VulnerableHandler)
    print("Vulnerable demo server running on port 8080")
    server.serve_forever()
