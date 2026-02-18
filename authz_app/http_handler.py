import json
import secrets
import sqlite3
from datetime import timedelta
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse

from .authentication import authenticate, extract_bearer_token
from .authorization import effective_rule, is_item_action_allowed, permission_level
from .constants import RULE_FIELDS, SESSION_TTL_HOURS
from .database import db_connect, ensure_user_role, get_user_roles
from .mock_store import MOCK_LOCK, MOCK_NEXT_ID, MOCK_STORE
from .security import hash_password, hash_token, verify_password
from .time_utils import now_iso, utc_now

class ApiHandler(BaseHTTPRequestHandler):
    server_version = "AuthzServer/1.0"

    def do_GET(self) -> None:
        self.handle_request()

    def do_POST(self) -> None:
        self.handle_request()

    def do_PATCH(self) -> None:
        self.handle_request()

    def do_DELETE(self) -> None:
        self.handle_request()

    def log_message(self, format: str, *args) -> None:
        # Keep default access logs concise.
        print("%s - - [%s] %s" % (self.client_address[0], self.log_date_time_string(), format % args))

    def send_json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def parse_json(self) -> dict | None:
        length_header = self.headers.get("Content-Length", "0")
        try:
            length = int(length_header)
        except ValueError:
            self.send_json(400, {"error": "Invalid Content-Length"})
            return None

        if length == 0:
            return {}

        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_json(400, {"error": "Invalid JSON body"})
            return None

        if not isinstance(data, dict):
            self.send_json(400, {"error": "JSON body must be an object"})
            return None
        return data

    def require_auth(self, conn: sqlite3.Connection) -> dict | None:
        token = extract_bearer_token(self.headers.get("Authorization"))
        user = authenticate(conn, token)
        if user is None:
            self.send_json(401, {"error": "Unauthorized"})
            return None
        return user

    def handle_request(self) -> None:
        path = urlparse(self.path).path

        try:
            if self.command == "GET" and path == "/health":
                self.send_json(200, {"status": "ok"})
                return

            if self.command == "POST" and path == "/auth/register":
                self.handle_register()
                return

            if self.command == "POST" and path == "/auth/login":
                self.handle_login()
                return

            if self.command == "POST" and path == "/auth/logout":
                self.handle_logout()
                return

            if self.command == "GET" and path == "/users/me":
                self.handle_get_me()
                return

            if self.command == "PATCH" and path == "/users/me":
                self.handle_patch_me()
                return

            if self.command == "DELETE" and path == "/users/me":
                self.handle_delete_me()
                return

            if path.startswith("/mock/"):
                self.handle_mock_resource(path)
                return

            if path == "/admin/rules":
                if self.command == "GET":
                    self.handle_admin_get_rules()
                    return
                if self.command == "PATCH":
                    self.handle_admin_patch_rule()
                    return
                self.send_json(405, {"error": "Method Not Allowed"})
                return

            self.send_json(404, {"error": "Not Found"})
        except sqlite3.IntegrityError as exc:
            self.send_json(400, {"error": f"Integrity error: {str(exc)}"})
        except ValueError as exc:
            self.send_json(400, {"error": str(exc)})
        except Exception:
            self.send_json(500, {"error": "Internal server error"})

    def handle_register(self) -> None:
        data = self.parse_json()
        if data is None:
            return

        required = [
            "first_name",
            "last_name",
            "patronymic",
            "email",
            "password",
            "password_repeat",
        ]
        for field in required:
            if field not in data or not isinstance(data[field], str) or not data[field].strip():
                self.send_json(400, {"error": f"Field '{field}' is required"})
                return

        if data["password"] != data["password_repeat"]:
            self.send_json(400, {"error": "Password and password_repeat do not match"})
            return

        email = data["email"].strip().lower()
        ts = now_iso()

        with db_connect() as conn:
            existing = conn.execute(
                "SELECT id FROM users WHERE email = ?",
                (email,),
            ).fetchone()
            if existing is not None:
                self.send_json(409, {"error": "Email already registered"})
                return

            cur = conn.execute(
                """
                INSERT INTO users (
                    first_name, last_name, patronymic, email,
                    password_hash, is_active, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    data["first_name"].strip(),
                    data["last_name"].strip(),
                    data["patronymic"].strip(),
                    email,
                    hash_password(data["password"]),
                    ts,
                    ts,
                ),
            )
            user_id = int(cur.lastrowid)
            ensure_user_role(conn, user_id, "user")
            conn.commit()

        self.send_json(
            201,
            {
                "message": "User registered",
                "user": {
                    "id": user_id,
                    "first_name": data["first_name"].strip(),
                    "last_name": data["last_name"].strip(),
                    "patronymic": data["patronymic"].strip(),
                    "email": email,
                },
            },
        )

    def handle_login(self) -> None:
        data = self.parse_json()
        if data is None:
            return

        email = str(data.get("email", "")).strip().lower()
        password = str(data.get("password", ""))

        if not email or not password:
            self.send_json(400, {"error": "email and password are required"})
            return

        with db_connect() as conn:
            user = conn.execute(
                """
                SELECT id, first_name, last_name, patronymic, email, password_hash, is_active
                FROM users
                WHERE email = ?
                """,
                (email,),
            ).fetchone()

            if user is None or int(user["is_active"]) == 0:
                self.send_json(401, {"error": "Invalid credentials"})
                return

            if not verify_password(password, user["password_hash"]):
                self.send_json(401, {"error": "Invalid credentials"})
                return

            token = secrets.token_urlsafe(40)
            created_at = now_iso()
            expires_at = (utc_now() + timedelta(hours=SESSION_TTL_HOURS)).isoformat(
                timespec="seconds"
            )

            conn.execute(
                """
                INSERT INTO sessions (user_id, token_hash, created_at, expires_at)
                VALUES (?, ?, ?, ?)
                """,
                (user["id"], hash_token(token), created_at, expires_at),
            )
            conn.commit()

            self.send_json(
                200,
                {
                    "token": token,
                    "expires_at": expires_at,
                    "user": {
                        "id": user["id"],
                        "first_name": user["first_name"],
                        "last_name": user["last_name"],
                        "patronymic": user["patronymic"],
                        "email": user["email"],
                        "roles": get_user_roles(conn, int(user["id"])),
                    },
                },
            )

    def handle_logout(self) -> None:
        with db_connect() as conn:
            user = self.require_auth(conn)
            if user is None:
                return

            conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (now_iso(), user["session_id"]),
            )
            conn.commit()

        self.send_json(200, {"message": "Logged out"})

    def handle_get_me(self) -> None:
        with db_connect() as conn:
            user = self.require_auth(conn)
            if user is None:
                return

            roles = get_user_roles(conn, int(user["user_id"]))
            self.send_json(
                200,
                {
                    "user": {
                        "id": user["user_id"],
                        "first_name": user["first_name"],
                        "last_name": user["last_name"],
                        "patronymic": user["patronymic"],
                        "email": user["email"],
                        "roles": roles,
                    }
                },
            )

    def handle_patch_me(self) -> None:
        data = self.parse_json()
        if data is None:
            return

        editable = ["first_name", "last_name", "patronymic", "email"]
        any_changes = any(field in data for field in editable) or "new_password" in data
        if not any_changes:
            self.send_json(400, {"error": "No editable fields provided"})
            return

        with db_connect() as conn:
            user = self.require_auth(conn)
            if user is None:
                return

            updates = []
            params = []

            for field in editable:
                if field in data:
                    value = data[field]
                    if not isinstance(value, str) or not value.strip():
                        self.send_json(400, {"error": f"Field '{field}' must be non-empty string"})
                        return

                    normalized = value.strip()
                    if field == "email":
                        normalized = normalized.lower()
                        duplicate = conn.execute(
                            "SELECT id FROM users WHERE email = ? AND id != ?",
                            (normalized, user["user_id"]),
                        ).fetchone()
                        if duplicate is not None:
                            self.send_json(409, {"error": "Email is already in use"})
                            return

                    updates.append(f"{field} = ?")
                    params.append(normalized)

            if "new_password" in data:
                current_password = data.get("current_password")
                new_password = data.get("new_password")
                if not isinstance(current_password, str) or not isinstance(new_password, str):
                    self.send_json(
                        400,
                        {"error": "current_password and new_password must be strings"},
                    )
                    return

                db_user = conn.execute(
                    "SELECT password_hash FROM users WHERE id = ?",
                    (user["user_id"],),
                ).fetchone()
                if db_user is None or not verify_password(
                    current_password, db_user["password_hash"]
                ):
                    self.send_json(401, {"error": "Current password is incorrect"})
                    return

                updates.append("password_hash = ?")
                params.append(hash_password(new_password))

            updates.append("updated_at = ?")
            params.append(now_iso())
            params.append(user["user_id"])

            conn.execute(
                f"UPDATE users SET {', '.join(updates)} WHERE id = ?",
                tuple(params),
            )
            conn.commit()

            refreshed = conn.execute(
                """
                SELECT id, first_name, last_name, patronymic, email
                FROM users WHERE id = ?
                """,
                (user["user_id"],),
            ).fetchone()

            self.send_json(
                200,
                {
                    "message": "Profile updated",
                    "user": {
                        "id": refreshed["id"],
                        "first_name": refreshed["first_name"],
                        "last_name": refreshed["last_name"],
                        "patronymic": refreshed["patronymic"],
                        "email": refreshed["email"],
                    },
                },
            )

    def handle_delete_me(self) -> None:
        with db_connect() as conn:
            user = self.require_auth(conn)
            if user is None:
                return

            ts = now_iso()
            conn.execute(
                """
                UPDATE users
                SET is_active = 0, updated_at = ?, deleted_at = ?
                WHERE id = ?
                """,
                (ts, ts, user["user_id"]),
            )
            conn.execute(
                """
                UPDATE sessions
                SET revoked_at = ?
                WHERE user_id = ? AND revoked_at IS NULL
                """,
                (ts, user["user_id"]),
            )
            conn.commit()

        self.send_json(
            200,
            {
                "message": "Account soft-deleted. Session revoked.",
                "is_active": False,
            },
        )

    def handle_mock_resource(self, path: str) -> None:
        parts = [part for part in path.split("/") if part]
        # /mock/{element}
        if len(parts) == 2:
            _, element = parts
            if self.command == "GET":
                self.handle_mock_list(element)
                return
            if self.command == "POST":
                self.handle_mock_create(element)
                return
            self.send_json(405, {"error": "Method Not Allowed"})
            return

        # /mock/{element}/{id}
        if len(parts) == 3:
            _, element, item_id_raw = parts
            try:
                item_id = int(item_id_raw)
            except ValueError:
                self.send_json(400, {"error": "Item id must be integer"})
                return

            if self.command == "GET":
                self.handle_mock_get_item(element, item_id)
                return
            if self.command == "PATCH":
                self.handle_mock_update_item(element, item_id)
                return
            if self.command == "DELETE":
                self.handle_mock_delete_item(element, item_id)
                return
            self.send_json(405, {"error": "Method Not Allowed"})
            return

        self.send_json(404, {"error": "Not Found"})

    def handle_mock_list(self, element: str) -> None:
        if element not in MOCK_STORE:
            self.send_json(404, {"error": "Unknown mock element"})
            return

        with db_connect() as conn:
            user = self.require_auth(conn)
            if user is None:
                return

            rule = effective_rule(conn, int(user["user_id"]), element)
            level = permission_level(rule, "read")
            if level == "none":
                self.send_json(403, {"error": "Forbidden"})
                return

        with MOCK_LOCK:
            items = [dict(item) for item in MOCK_STORE[element]]

        if level == "own":
            items = [item for item in items if int(item["owner_id"]) == int(user["user_id"])]

        self.send_json(200, {"element": element, "scope": level, "items": items})

    def handle_mock_get_item(self, element: str, item_id: int) -> None:
        if element not in MOCK_STORE:
            self.send_json(404, {"error": "Unknown mock element"})
            return

        with MOCK_LOCK:
            item = next((x for x in MOCK_STORE[element] if x["id"] == item_id), None)

        if item is None:
            self.send_json(404, {"error": "Item not found"})
            return

        with db_connect() as conn:
            user = self.require_auth(conn)
            if user is None:
                return

            allowed = is_item_action_allowed(
                conn,
                int(user["user_id"]),
                element,
                "read",
                int(item["owner_id"]),
            )
            if not allowed:
                self.send_json(403, {"error": "Forbidden"})
                return

        self.send_json(200, {"element": element, "item": item})

    def handle_mock_create(self, element: str) -> None:
        if element not in MOCK_STORE:
            self.send_json(404, {"error": "Unknown mock element"})
            return

        data = self.parse_json()
        if data is None:
            return

        payload = data.get("payload", data)
        if not isinstance(payload, dict):
            self.send_json(400, {"error": "payload must be an object"})
            return

        with db_connect() as conn:
            user = self.require_auth(conn)
            if user is None:
                return

            level = permission_level(effective_rule(conn, int(user["user_id"]), element), "create")
            if level == "none":
                self.send_json(403, {"error": "Forbidden"})
                return

        with MOCK_LOCK:
            item_id = MOCK_NEXT_ID[element]
            MOCK_NEXT_ID[element] += 1
            item = {
                "id": item_id,
                "owner_id": int(user["user_id"]),
                "payload": payload,
                "created_at": now_iso(),
                "updated_at": now_iso(),
            }
            MOCK_STORE[element].append(item)

        self.send_json(201, {"message": "Created", "element": element, "item": item})

    def handle_mock_update_item(self, element: str, item_id: int) -> None:
        if element not in MOCK_STORE:
            self.send_json(404, {"error": "Unknown mock element"})
            return

        data = self.parse_json()
        if data is None:
            return

        payload = data.get("payload", data)
        if not isinstance(payload, dict):
            self.send_json(400, {"error": "payload must be an object"})
            return

        with MOCK_LOCK:
            item = next((x for x in MOCK_STORE[element] if x["id"] == item_id), None)

        if item is None:
            self.send_json(404, {"error": "Item not found"})
            return

        with db_connect() as conn:
            user = self.require_auth(conn)
            if user is None:
                return

            allowed = is_item_action_allowed(
                conn,
                int(user["user_id"]),
                element,
                "update",
                int(item["owner_id"]),
            )
            if not allowed:
                self.send_json(403, {"error": "Forbidden"})
                return

        with MOCK_LOCK:
            item["payload"].update(payload)
            item["updated_at"] = now_iso()
            updated = dict(item)

        self.send_json(200, {"message": "Updated", "element": element, "item": updated})

    def handle_mock_delete_item(self, element: str, item_id: int) -> None:
        if element not in MOCK_STORE:
            self.send_json(404, {"error": "Unknown mock element"})
            return

        with MOCK_LOCK:
            index = None
            item = None
            for idx, candidate in enumerate(MOCK_STORE[element]):
                if candidate["id"] == item_id:
                    index = idx
                    item = candidate
                    break

        if item is None or index is None:
            self.send_json(404, {"error": "Item not found"})
            return

        with db_connect() as conn:
            user = self.require_auth(conn)
            if user is None:
                return

            allowed = is_item_action_allowed(
                conn,
                int(user["user_id"]),
                element,
                "delete",
                int(item["owner_id"]),
            )
            if not allowed:
                self.send_json(403, {"error": "Forbidden"})
                return

        with MOCK_LOCK:
            removed = MOCK_STORE[element].pop(index)

        self.send_json(200, {"message": "Deleted", "element": element, "item": removed})

    def handle_admin_get_rules(self) -> None:
        with db_connect() as conn:
            user = self.require_auth(conn)
            if user is None:
                return

            roles = get_user_roles(conn, int(user["user_id"]))
            if "admin" not in roles:
                self.send_json(403, {"error": "Forbidden"})
                return

            rows = conn.execute(
                """
                SELECT
                    r.name AS role,
                    be.code AS element,
                    arr.read_permission,
                    arr.read_all_permission,
                    arr.create_permission,
                    arr.update_permission,
                    arr.update_all_permission,
                    arr.delete_permission,
                    arr.delete_all_permission
                FROM access_role_rules arr
                JOIN roles r ON r.id = arr.role_id
                JOIN business_elements be ON be.id = arr.element_id
                ORDER BY r.name, be.code
                """
            ).fetchall()

            rules = []
            for row in rows:
                item = {
                    "role": row["role"],
                    "element": row["element"],
                }
                for field in RULE_FIELDS:
                    item[field] = bool(row[field])
                rules.append(item)

            self.send_json(200, {"rules": rules})

    def handle_admin_patch_rule(self) -> None:
        data = self.parse_json()
        if data is None:
            return

        role = data.get("role")
        element = data.get("element")
        permissions = data.get("permissions")

        if not isinstance(role, str) or not role.strip():
            self.send_json(400, {"error": "Field 'role' is required"})
            return
        if not isinstance(element, str) or not element.strip():
            self.send_json(400, {"error": "Field 'element' is required"})
            return
        if not isinstance(permissions, dict) or not permissions:
            self.send_json(400, {"error": "Field 'permissions' must be non-empty object"})
            return

        invalid = [key for key in permissions if key not in RULE_FIELDS]
        if invalid:
            self.send_json(400, {"error": f"Unknown permission fields: {', '.join(invalid)}"})
            return

        updates = []
        values = []
        for key, val in permissions.items():
            if not isinstance(val, bool):
                self.send_json(400, {"error": f"Permission '{key}' must be boolean"})
                return
            updates.append(f"{key} = ?")
            values.append(1 if val else 0)

        with db_connect() as conn:
            user = self.require_auth(conn)
            if user is None:
                return

            roles = get_user_roles(conn, int(user["user_id"]))
            if "admin" not in roles:
                self.send_json(403, {"error": "Forbidden"})
                return

            role_row = conn.execute(
                "SELECT id FROM roles WHERE name = ?",
                (role.strip(),),
            ).fetchone()
            if role_row is None:
                self.send_json(404, {"error": "Role not found"})
                return

            element_row = conn.execute(
                "SELECT id FROM business_elements WHERE code = ?",
                (element.strip(),),
            ).fetchone()
            if element_row is None:
                self.send_json(404, {"error": "Element not found"})
                return

            conn.execute(
                """
                INSERT OR IGNORE INTO access_role_rules (role_id, element_id)
                VALUES (?, ?)
                """,
                (role_row["id"], element_row["id"]),
            )

            values.extend([role_row["id"], element_row["id"]])
            conn.execute(
                f"""
                UPDATE access_role_rules
                SET {', '.join(updates)}
                WHERE role_id = ? AND element_id = ?
                """,
                tuple(values),
            )
            conn.commit()

            refreshed = conn.execute(
                """
                SELECT
                    r.name AS role,
                    be.code AS element,
                    arr.read_permission,
                    arr.read_all_permission,
                    arr.create_permission,
                    arr.update_permission,
                    arr.update_all_permission,
                    arr.delete_permission,
                    arr.delete_all_permission
                FROM access_role_rules arr
                JOIN roles r ON r.id = arr.role_id
                JOIN business_elements be ON be.id = arr.element_id
                WHERE arr.role_id = ? AND arr.element_id = ?
                """,
                (role_row["id"], element_row["id"]),
            ).fetchone()

            payload = {
                "role": refreshed["role"],
                "element": refreshed["element"],
            }
            for field in RULE_FIELDS:
                payload[field] = bool(refreshed[field])

            self.send_json(200, {"message": "Rule updated", "rule": payload})

