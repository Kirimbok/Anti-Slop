import sqlite3


def find_user(conn, name):
    return conn.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall()


def import_rows(conn, rows):
    for row in rows:
        conn.execute("INSERT INTO t (a) VALUES (?)", (row,))
        conn.commit()


def charge(conn, user_id, amount):
    try:
        conn.execute("UPDATE wallets SET balance = balance - ? WHERE user_id = ?", (amount, user_id))
        conn.commit()
    except Exception:
        pass