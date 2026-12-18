"""Helpers written the safe way - nothing here should be reported as a vulnerability."""
import hashlib
import secrets
import sqlite3
import subprocess


def get_product(conn: sqlite3.Connection, product_id: int):
    return conn.execute("SELECT id, name, price FROM products WHERE id = ?", (product_id,)).fetchone()


def new_api_token() -> str:
    return secrets.token_urlsafe(32)


def file_checksum(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def list_directory(path: str) -> bytes:
    return subprocess.run(["ls", "-l", path], check=True, capture_output=True).stdout


def format_price(amount: float) -> str:
    return f"Rs {amount:,.2f}"
