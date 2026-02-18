import sqlite3

from .security import hash_token
from .time_utils import now_iso, parse_iso, utc_now


def extract_bearer_token(auth_header: str | None) -> str | None:
    if not auth_header:
        return None

    prefix = "Bearer "
    if not auth_header.startswith(prefix):
        return None

    token = auth_header[len(prefix) :].strip()
    return token or None


def authenticate(conn: sqlite3.Connection, token: str | None) -> dict | None:
    if not token:
        return None

    row = conn.execute(
        """
        SELECT
            s.id AS session_id,
            s.user_id,
            s.expires_at,
            u.first_name,
            u.last_name,
            u.patronymic,
            u.email,
            u.is_active
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ? AND s.revoked_at IS NULL
        """,
        (hash_token(token),),
    ).fetchone()

    if row is None:
        return None
    if int(row["is_active"]) == 0:
        return None
    if parse_iso(row["expires_at"]) <= utc_now():
        conn.execute(
            "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            (now_iso(), row["session_id"]),
        )
        conn.commit()
        return None

    return dict(row)
