import logging
import os
import sqlite3

log = logging.getLogger(__name__)
DB_PASSWORD = os.environ.get("DB_PASSWORD")


def find_user(conn, name):
    return conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()


def import_rows(conn, rows):
    with conn:
        conn.executemany("INSERT INTO t (a) VALUES (?)", [(r,) for r in rows])


def charge(conn, user_id, amount):
    try:
        conn.execute("UPDATE wallets SET balance = balance - ? WHERE user_id = ?", (amount, user_id))
        conn.commit()
    except Exception:
        conn.rollback()
        log.exception("charge failed")
        raise