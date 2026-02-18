import sqlite3

from .constants import RULE_FIELDS


def permission_level(rule: dict[str, int], action: str) -> str:
    if action == "create":
        return "all" if rule["create_permission"] else "none"

    own_field = f"{action}_permission"
    all_field = f"{action}_all_permission"

    if rule.get(all_field, 0):
        return "all"
    if rule.get(own_field, 0):
        return "own"
    return "none"


def effective_rule(conn: sqlite3.Connection, user_id: int, element_code: str) -> dict[str, int]:
    row = conn.execute(
        """
        SELECT
            COALESCE(MAX(arr.read_permission), 0) AS read_permission,
            COALESCE(MAX(arr.read_all_permission), 0) AS read_all_permission,
            COALESCE(MAX(arr.create_permission), 0) AS create_permission,
            COALESCE(MAX(arr.update_permission), 0) AS update_permission,
            COALESCE(MAX(arr.update_all_permission), 0) AS update_all_permission,
            COALESCE(MAX(arr.delete_permission), 0) AS delete_permission,
            COALESCE(MAX(arr.delete_all_permission), 0) AS delete_all_permission
        FROM access_role_rules arr
        JOIN business_elements be ON be.id = arr.element_id
        JOIN user_roles ur ON ur.role_id = arr.role_id
        WHERE be.code = ? AND ur.user_id = ?
        """,
        (element_code, user_id),
    ).fetchone()

    if row is None:
        return {field: 0 for field in RULE_FIELDS}
    return {field: int(row[field]) for field in RULE_FIELDS}


def is_item_action_allowed(
    conn: sqlite3.Connection,
    user_id: int,
    element: str,
    action: str,
    owner_id: int,
) -> bool:
    rule = effective_rule(conn, user_id, element)
    level = permission_level(rule, action)

    if level == "all":
        return True
    if level == "own" and owner_id == user_id:
        return True
    return False
