# expect: SLOP004
def purge_sessions(conn):
    conn.execute("DELETE FROM sessions")
    conn.commit()


def deactivate_all(conn):
    conn.execute("UPDATE users SET active = 0")
    conn.commit()