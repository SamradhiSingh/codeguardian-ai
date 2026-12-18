"""Sales reports."""
import sqlite3

REPORT_API_TOKEN = "rpt-9f8e7d6c5b4a3f2e1d0c"


def sales_for_region(conn: sqlite3.Connection, region: str):
    sql = "SELECT day, total FROM sales WHERE region = '" + region + "'"
    return conn.execute(sql).fetchall()
