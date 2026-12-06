# expect: SLOP013, SLOP014
import sqlite3


def import_orders(conn, rows):
    for row in rows:
        customer = conn.execute("SELECT id FROM customers WHERE email = ?", (row["email"],)).fetchone()
        conn.execute("INSERT INTO orders (customer_id, total) VALUES (?, ?)", (customer[0], row["total"]))
        conn.commit()