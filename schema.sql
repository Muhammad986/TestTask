PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    patronymic TEXT,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT
);

CREATE TABLE IF NOT EXISTS business_elements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_roles (
    user_id INTEGER NOT NULL,
    role_id INTEGER NOT NULL,
    PRIMARY KEY (user_id, role_id),
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (role_id) REFERENCES roles(id)
);

CREATE TABLE IF NOT EXISTS access_role_rules (
    role_id INTEGER NOT NULL,
    element_id INTEGER NOT NULL,
    read_permission INTEGER NOT NULL DEFAULT 0,
    read_all_permission INTEGER NOT NULL DEFAULT 0,
    create_permission INTEGER NOT NULL DEFAULT 0,
    update_permission INTEGER NOT NULL DEFAULT 0,
    update_all_permission INTEGER NOT NULL DEFAULT 0,
    delete_permission INTEGER NOT NULL DEFAULT 0,
    delete_all_permission INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (role_id, element_id),
    FOREIGN KEY (role_id) REFERENCES roles(id),
    FOREIGN KEY (element_id) REFERENCES business_elements(id)
);

INSERT OR IGNORE INTO roles (name, description) VALUES
    ('admin', 'Full access to all resources and access rules'),
    ('manager', 'Operational role with broad rights to business objects'),
    ('user', 'Regular authenticated user'),
    ('guest', 'Limited read-only role');

INSERT OR IGNORE INTO business_elements (code, title) VALUES
    ('users_profile', 'Own profile settings'),
    ('products', 'Products mock resource'),
    ('orders', 'Orders mock resource'),
    ('access_rules', 'Authorization matrix management');

-- Admin: full rights to everything.
INSERT OR IGNORE INTO access_role_rules (
    role_id, element_id,
    read_permission, read_all_permission, create_permission,
    update_permission, update_all_permission,
    delete_permission, delete_all_permission
) VALUES
((SELECT id FROM roles WHERE name = 'admin'), (SELECT id FROM business_elements WHERE code = 'users_profile'), 1, 1, 1, 1, 1, 1, 1),
((SELECT id FROM roles WHERE name = 'admin'), (SELECT id FROM business_elements WHERE code = 'products'), 1, 1, 1, 1, 1, 1, 1),
((SELECT id FROM roles WHERE name = 'admin'), (SELECT id FROM business_elements WHERE code = 'orders'), 1, 1, 1, 1, 1, 1, 1),
((SELECT id FROM roles WHERE name = 'admin'), (SELECT id FROM business_elements WHERE code = 'access_rules'), 1, 1, 1, 1, 1, 1, 1);

-- Manager: wide rights on business data, no access to rules.
INSERT OR IGNORE INTO access_role_rules (
    role_id, element_id,
    read_permission, read_all_permission, create_permission,
    update_permission, update_all_permission,
    delete_permission, delete_all_permission
) VALUES
((SELECT id FROM roles WHERE name = 'manager'), (SELECT id FROM business_elements WHERE code = 'users_profile'), 1, 0, 0, 1, 0, 1, 0),
((SELECT id FROM roles WHERE name = 'manager'), (SELECT id FROM business_elements WHERE code = 'products'), 1, 1, 1, 1, 1, 1, 0),
((SELECT id FROM roles WHERE name = 'manager'), (SELECT id FROM business_elements WHERE code = 'orders'), 1, 1, 1, 1, 1, 1, 0),
((SELECT id FROM roles WHERE name = 'manager'), (SELECT id FROM business_elements WHERE code = 'access_rules'), 0, 0, 0, 0, 0, 0, 0);

-- User: own profile + own orders + product catalog reading.
INSERT OR IGNORE INTO access_role_rules (
    role_id, element_id,
    read_permission, read_all_permission, create_permission,
    update_permission, update_all_permission,
    delete_permission, delete_all_permission
) VALUES
((SELECT id FROM roles WHERE name = 'user'), (SELECT id FROM business_elements WHERE code = 'users_profile'), 1, 0, 0, 1, 0, 1, 0),
((SELECT id FROM roles WHERE name = 'user'), (SELECT id FROM business_elements WHERE code = 'products'), 1, 1, 0, 0, 0, 0, 0),
((SELECT id FROM roles WHERE name = 'user'), (SELECT id FROM business_elements WHERE code = 'orders'), 1, 0, 1, 1, 0, 1, 0),
((SELECT id FROM roles WHERE name = 'user'), (SELECT id FROM business_elements WHERE code = 'access_rules'), 0, 0, 0, 0, 0, 0, 0);

-- Guest: read-only products.
INSERT OR IGNORE INTO access_role_rules (
    role_id, element_id,
    read_permission, read_all_permission, create_permission,
    update_permission, update_all_permission,
    delete_permission, delete_all_permission
) VALUES
((SELECT id FROM roles WHERE name = 'guest'), (SELECT id FROM business_elements WHERE code = 'users_profile'), 0, 0, 0, 0, 0, 0, 0),
((SELECT id FROM roles WHERE name = 'guest'), (SELECT id FROM business_elements WHERE code = 'products'), 1, 1, 0, 0, 0, 0, 0),
((SELECT id FROM roles WHERE name = 'guest'), (SELECT id FROM business_elements WHERE code = 'orders'), 0, 0, 0, 0, 0, 0, 0),
((SELECT id FROM roles WHERE name = 'guest'), (SELECT id FROM business_elements WHERE code = 'access_rules'), 0, 0, 0, 0, 0, 0, 0);
