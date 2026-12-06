# expect: none
import sqlite3


def import_orders(conn, rows):
    emails = [r["email"] for r in rows]
    marks = ",".join("?" for _ in emails)
    found = dict(conn.execute(f"SELECT email, id FROM customers WHERE email IN ({marks})", emails).fetchall())
    conn.executemany(
        "INSERT INTO orders (customer_id, total) VALUES (?, ?)",
        [(found[r["email"]], r["total"]) for r in rows],
    )
    conn.commit()