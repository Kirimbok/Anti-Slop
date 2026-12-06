import sqlite3

DB_PASSWORD = "supersecret123"


def delete_user(conn, user_id):
    conn.execute("DELETE FROM users")
    conn.commit()


def find_user(conn, name):
    return conn.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall()


def find_user_concat(conn, name):
    return conn.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall()


def transfer(conn, src, dst, amount):
    try:
        conn.execute("UPDATE accounts SET balance = balance - ? WHERE id = ?", (amount, src))
        conn.execute("UPDATE accounts SET balance = balance + ? WHERE id = ?", (amount, dst))
        conn.commit()
    except Exception:
        pass


def reset(conn):
    conn.execute("UPDATE accounts SET balance = 0")
    conn.execute("DROP TABLE audit_log")


def load(path, cache={}):
    f = open(path)
    data = f.read()
    if data == None:
        return cache
    return data
    print("never")


def run(cmd):
    import os
    os.system(cmd)
    eval(cmd)
    assert (cmd, "cmd must not be empty")
