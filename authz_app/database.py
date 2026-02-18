import sqlite3

from .constants import DB_PATH, SCHEMA_PATH
from .security import hash_password
from .time_utils import now_iso


def db_connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_user_roles(conn: sqlite3.Connection, user_id: int) -> list[str]:
    rows = conn.execute(
        """
        SELECT r.name
        FROM user_roles ur
        JOIN roles r ON r.id = ur.role_id
        WHERE ur.user_id = ?
        ORDER BY r.name
        """,
        (user_id,),
    ).fetchall()
    return [row["name"] for row in rows]


def ensure_user_role(conn: sqlite3.Connection, user_id: int, role_name: str) -> None:
    role = conn.execute("SELECT id FROM roles WHERE name = ?", (role_name,)).fetchone()
    if role is None:
        raise ValueError(f"Role not found: {role_name}")

    conn.execute(
        "INSERT OR IGNORE INTO user_roles (user_id, role_id) VALUES (?, ?)",
        (user_id, role["id"]),
    )


def ensure_seed_user(
    conn: sqlite3.Connection,
    first_name: str,
    last_name: str,
    patronymic: str,
    email: str,
    password: str,
    role: str,
) -> None:
    row = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    if row is None:
        ts = now_iso()
        password_hash = hash_password(password)
        cur = conn.execute(
            """
            INSERT INTO users (
                first_name, last_name, patronymic, email,
                password_hash, is_active, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (first_name, last_name, patronymic, email, password_hash, ts, ts),
        )
        user_id = cur.lastrowid
    else:
        user_id = row["id"]

    ensure_user_role(conn, int(user_id), role)


def init_db() -> None:
    if not SCHEMA_PATH.exists():
        raise RuntimeError("schema.sql is missing")

    with db_connect() as conn:
        conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))

        ensure_seed_user(
            conn,
            first_name="System",
            last_name="Admin",
            patronymic="",
            email="admin@example.com",
            password="admin123",
            role="admin",
        )
        ensure_seed_user(
            conn,
            first_name="Sales",
            last_name="Manager",
            patronymic="",
            email="manager@example.com",
            password="manager123",
            role="manager",
        )
        ensure_seed_user(
            conn,
            first_name="Default",
            last_name="User",
            patronymic="",
            email="user@example.com",
            password="user123",
            role="user",
        )

        conn.commit()
