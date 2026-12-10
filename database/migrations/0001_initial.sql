-- Skema awal Kochengsdex Web Control Panel.
-- Semua timestamp disimpan dalam ISO-8601 UTC.

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    github_id INTEGER NOT NULL UNIQUE,
    login TEXT NOT NULL,
    name TEXT,
    email TEXT,
    avatar_url TEXT,
    created_at TEXT NOT NULL,
    last_login_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip TEXT,
    user_agent TEXT,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id);

CREATE TABLE IF NOT EXISTS credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('github_oauth', 'github_pat', 'tailscale')),
    ciphertext TEXT NOT NULL,
    metadata TEXT NOT NULL DEFAULT '{}',
    validated_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (user_id, kind)
);

CREATE TABLE IF NOT EXISTS rdp_configs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    repo_owner TEXT NOT NULL,
    repo_name TEXT NOT NULL,
    repo_visibility TEXT NOT NULL DEFAULT 'private' CHECK (repo_visibility IN ('private', 'public')),
    repo_url TEXT,
    setup_state TEXT NOT NULL DEFAULT 'pending',
    rdp_username TEXT NOT NULL,
    password_ciphertext TEXT NOT NULL,
    password_generated INTEGER NOT NULL DEFAULT 0,
    session_minutes INTEGER NOT NULL DEFAULT 350,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rdp_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    run_id INTEGER,
    repo_full_name TEXT,
    status TEXT NOT NULL DEFAULT 'provisioning',
    phase TEXT NOT NULL DEFAULT 'validating',
    progress_note TEXT,
    conclusion TEXT,
    workflow_url TEXT,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    connection_ready INTEGER NOT NULL DEFAULT 0,
    ip TEXT,
    hostname TEXT,
    port INTEGER,
    rdp_username TEXT,
    password_ciphertext TEXT,
    started_at TEXT,
    expires_at TEXT,
    finished_at TEXT,
    error TEXT,
    last_checked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rdp_sessions_user ON rdp_sessions(user_id, id DESC);

-- Satu pengguna hanya boleh punya satu sesi aktif pada satu waktu.
CREATE UNIQUE INDEX IF NOT EXISTS idx_rdp_sessions_one_active
    ON rdp_sessions(user_id)
    WHERE status IN ('provisioning', 'cancelling', 'queued', 'requested', 'pending', 'in_progress', 'waiting');

CREATE TABLE IF NOT EXISTS activity_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    level TEXT NOT NULL DEFAULT 'info' CHECK (level IN ('info', 'success', 'warning', 'error')),
    source TEXT NOT NULL DEFAULT 'system',
    message TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_activity_user ON activity_logs(user_id, id DESC);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    action TEXT NOT NULL,
    detail TEXT,
    ip TEXT,
    user_agent TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_logs(user_id, id DESC);
