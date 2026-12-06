import logging
import os

log = logging.getLogger(__name__)
DB_PASSWORD = os.environ.get("DB_PASSWORD")


def delete_user(conn, user_id):
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()


def find_user(conn, name):
    return conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()


def transfer(conn, src, dst, amount):
    try:
        conn.execute("UPDATE accounts SET balance = balance - ? WHERE id = ?", (amount, src))
        conn.execute("UPDATE accounts SET balance = balance + ? WHERE id = ?", (amount, dst))
        conn.commit()
    except Exception:
        conn.rollback()
        log.exception("transfer failed")
        raise


def load(path, cache=None):
    cache = {} if cache is None else cache
    with open(path) as f:
        data = f.read()
    if data is None:
        return cache
    return data
