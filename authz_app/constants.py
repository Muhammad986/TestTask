from pathlib import Path

DB_PATH = Path("app.db")
SCHEMA_PATH = Path("schema.sql")
HOST = "127.0.0.1"
PORT = 8000
PASSWORD_ITERATIONS = 200_000
SESSION_TTL_HOURS = 12

RULE_FIELDS = [
    "read_permission",
    "read_all_permission",
    "create_permission",
    "update_permission",
    "update_all_permission",
    "delete_permission",
    "delete_all_permission",
]
