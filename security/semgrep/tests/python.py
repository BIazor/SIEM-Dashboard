"""Test targets for security/semgrep/rules/python.yaml.

Run them with:

    semgrep --test --config security/semgrep/rules security/semgrep/tests

Annotations are comments on the line before the code under test:
`ruleid:` expects a finding, `ok:` expects none. Nothing here is executable
application code; the file is excluded from scans by .semgrepignore.
"""

import hashlib
import os
import ssl  # noqa: F401  (used by a negative case)
import subprocess

import httpx
from sqlalchemy import text


def unsafe_sql(db, user_input):
    # ruleid: aegis-sql-injection-dynamic-query
    db.execute(f"SELECT * FROM alerts WHERE host = '{user_input}'")
    # ruleid: aegis-sql-injection-dynamic-query
    db.execute("SELECT * FROM alerts WHERE host = '" + user_input + "'")
    # ruleid: aegis-sql-injection-dynamic-query
    db.execute(text(f"DELETE FROM alerts WHERE id = {user_input}"))


def safe_sql(db, user_input):
    # ok: aegis-sql-injection-dynamic-query
    db.execute(text("SELECT * FROM alerts WHERE host = :host"), {"host": user_input})


def safe_pragma(cursor, timeout_ms):
    # ok: aegis-sql-injection-dynamic-query
    cursor.execute(f"PRAGMA busy_timeout={int(timeout_ms)}")


def unsafe_shell(host):
    # ruleid: aegis-command-injection-shell
    subprocess.run(f"ping -n 1 {host}", shell=True)
    # ruleid: aegis-command-injection-shell
    os.system("whoami")


def safe_shell(host):
    # ok: aegis-command-injection-shell
    subprocess.run(["ping", "-n", "1", host], check=False)


def weak_hash(data):
    # ruleid: aegis-insecure-hash-algorithm
    hashlib.md5(data)
    # ruleid: aegis-insecure-hash-algorithm
    hashlib.sha1(data)
    # ok: aegis-insecure-hash-algorithm
    hashlib.sha256(data)


def hardcoded():
    # ruleid: aegis-hardcoded-credential
    API_KEY = "9f8a7b6c5d4e3f2a1b0c2d3e4f5a6b7c"  # gitleaks:allow fake value for the rule test
    # ok: aegis-hardcoded-credential
    api_key = os.environ["API_KEY"]
    # ok: aegis-hardcoded-credential
    password = ""
    # ok: aegis-hardcoded-credential
    demo_password = "example-placeholder-value"


def tls(client):
    # ruleid: aegis-disabled-tls-verification
    httpx.get("https://example.com", verify=False)
    # ok: aegis-disabled-tls-verification
    httpx.get("https://example.com")


def dynamic_exec(user_input):
    # ruleid: aegis-dynamic-code-execution
    eval(user_input)
