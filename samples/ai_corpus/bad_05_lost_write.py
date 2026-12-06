# expect: SLOP015
import sqlite3


def save_event(name):
    conn = sqlite3.connect("app.db")
    conn.execute("INSERT INTO events (name) VALUES (?)", (name,))
    conn.close()