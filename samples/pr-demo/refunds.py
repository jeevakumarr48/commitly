"""DEMO ONLY (do not merge): an intentionally insecure change used to show the Commitly PR gate on GitHub.

The query below is built with an f-string, so an attacker-controlled order_id can inject SQL (CWE-89).
The secure version would be: db.execute("SELECT * FROM refunds WHERE order_id = ?", (order_id,))."""
import sqlite3


def find_refunds(db: sqlite3.Connection, order_id: str):
    return db.execute(f"SELECT * FROM refunds WHERE order_id = '{order_id}'").fetchall()
