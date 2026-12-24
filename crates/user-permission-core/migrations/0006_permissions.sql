-- 権限を登録するアプリ。key は権限名の接頭辞になる ("wiki" → "wiki/page.edit")。
CREATE TABLE IF NOT EXISTS apps (
    key TEXT PRIMARY KEY NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 付与できる権限の一覧。app_key が NULL の行は UserPermission 自身の
-- システム権限で、起動時に登録される。
CREATE TABLE IF NOT EXISTS permissions (
    name TEXT PRIMARY KEY NOT NULL,
    app_key TEXT REFERENCES apps(key) ON DELETE CASCADE,
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS group_permissions (
    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    permission TEXT NOT NULL REFERENCES permissions(name) ON DELETE CASCADE,
    granted_at TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (group_id, permission)
);
