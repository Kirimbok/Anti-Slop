# expect: none
import logging

log = logging.getLogger(__name__)


def charge(conn, user_id, amount):
    try:
        conn.execute("UPDATE wallets SET balance = balance - ? WHERE user_id = ?", (amount, user_id))
        conn.execute("INSERT INTO payments (user_id, amount) VALUES (?, ?)", (user_id, amount))
        conn.commit()
    except Exception:
        conn.rollback()
        log.exception("charge failed")
        raise