# expect: none
import sqlite3


def save_event(name):
    with sqlite3.connect("app.db") as conn:
        conn.execute("INSERT INTO events (name) VALUES (?)", (name,))


def save_event_explicit(name):
    conn = sqlite3.connect("app.db")
    try:
        conn.execute("INSERT INTO events (name) VALUES (?)", (name,))
        conn.commit()
    finally:
        conn.close()