# expect: SLOP001, SLOP012
import logging

log = logging.getLogger(__name__)


def charge(conn, user_id, amount):
    try:
        conn.execute("UPDATE wallets SET balance = balance - ? WHERE user_id = ?", (amount, user_id))
        conn.execute("INSERT INTO payments (user_id, amount) VALUES (?, ?)", (user_id, amount))
        conn.commit()
    except Exception as e:
        log.error("charge failed: %s", e)


def refund(conn, payment_id):
    try:
        conn.execute("UPDATE payments SET refunded = 1 WHERE id = ?", (payment_id,))
        conn.commit()
    except Exception:
        pass