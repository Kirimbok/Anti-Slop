# expect: none
def search_users(db, term):
    return db.execute("SELECT id, name FROM users WHERE name LIKE ?", (f"%{term}%",)).fetchall()


def reset_user(db, user_id):
    db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    db.commit()