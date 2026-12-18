"""Database helpers."""
import sqlite3

from .config import DATABASE_PATH


def get_connection():
    return sqlite3.connect(DATABASE_PATH)


def find_user(username):
    conn = get_connection()
    cursor = conn.cursor()
    query = f"SELECT id, username, email FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()


def find_orders(user_id):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, total FROM orders WHERE user_id = ?", (user_id,))
    rows = cursor.fetchall()
    conn.close()
    return rows


def search_products(term, sort_column):
    conn = get_connection()
    sql = "SELECT id, name, price FROM products WHERE name LIKE '%" + term + "%' ORDER BY " + sort_column
    rows = conn.execute(sql).fetchall()
    conn.close()
    return rows
