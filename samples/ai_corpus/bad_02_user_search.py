# expect: SLOP007
def search_users(db, term):
    query = f"SELECT id, name FROM users WHERE name LIKE '%{term}%'"
    return db.execute(query).fetchall()


def search_users_v2(db, term):
    return db.execute("SELECT id, name FROM users WHERE name LIKE '%" + term + "%'").fetchall()