CREATE TABLE IF NOT EXISTS users (
    id           TEXT PRIMARY KEY,
    google_sub   TEXT NOT NULL UNIQUE,
    email        TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    role         TEXT NOT NULL CHECK (role IN ('player', 'admin')),
    status       TEXT NOT NULL CHECK (status IN ('pending', 'active', 'blocked')),
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tailscale_config (
    id                      INTEGER PRIMARY KEY CHECK (id = 1),
    tailnet                 TEXT NOT NULL,
    client_oauth_id         TEXT NOT NULL,
    client_oauth_secret_enc BLOB NOT NULL,
    admin_oauth_id          TEXT NOT NULL,
    admin_oauth_secret_enc  BLOB NOT NULL,
    updated_by              TEXT NOT NULL REFERENCES users(id),
    updated_at              INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS client_devices (
    id                  TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL REFERENCES users(id),
    name                TEXT NOT NULL,
    tailscale_device_id TEXT NOT NULL UNIQUE,
    stable_id           TEXT NOT NULL UNIQUE,
    node_key            TEXT NOT NULL,
    node_id             INTEGER NOT NULL DEFAULT 0,
    status              TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'revoked')),
    approved_by         TEXT REFERENCES users(id),
    approved_at         INTEGER,
    last_seen_at        INTEGER,
    created_at          INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_client_devices_name_active ON client_devices(name) WHERE status != 'revoked';
CREATE INDEX IF NOT EXISTS idx_client_devices_user ON client_devices(user_id);

CREATE TABLE IF NOT EXISTS enrollments (
    id                  TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL REFERENCES users(id),
    expected_hostname   TEXT NOT NULL,
    tailscale_key_id    TEXT NOT NULL DEFAULT '',
    tailscale_device_id TEXT NOT NULL DEFAULT '',
    node_key            TEXT NOT NULL DEFAULT '',
    stable_id           TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL CHECK (status IN ('key_issued', 'claimed', 'approved', 'expired', 'rejected')),
    expires_at          INTEGER NOT NULL,
    created_at          INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_enrollments_user_status ON enrollments(user_id, status);

CREATE TABLE IF NOT EXISTS game_servers (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL UNIQUE,
    hostname            TEXT NOT NULL UNIQUE,
    tailscale_device_id TEXT NOT NULL DEFAULT '',
    stable_id           TEXT NOT NULL DEFAULT '',
    region              TEXT NOT NULL DEFAULT '',
    forwards_json       TEXT NOT NULL,
    service_token_hash  TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('provisioning', 'active', 'disabled')),
    created_by          TEXT NOT NULL REFERENCES users(id),
    created_at          INTEGER NOT NULL
);
