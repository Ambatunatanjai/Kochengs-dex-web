-- Bot Manager: konfigurasi project per pengguna, token agen runner
-- per sesi, antrean perintah, dan log konsol bot. Semua aditif.

CREATE TABLE IF NOT EXISTS bot_configs (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    runtime TEXT NOT NULL DEFAULT 'auto' CHECK (runtime IN ('auto', 'node', 'python')),
    entry_point TEXT,
    auto_start INTEGER NOT NULL DEFAULT 0,
    bot_status TEXT NOT NULL DEFAULT 'offline',
    bot_pid INTEGER,
    bot_started_at TEXT,
    bot_exit_code INTEGER,
    bot_error TEXT,
    bot_cpu_percent REAL,
    bot_mem_mb REAL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bot_agent_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL UNIQUE REFERENCES rdp_sessions(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL,
    token_ciphertext TEXT,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    hostname TEXT,
    run_id TEXT,
    agent_version TEXT,
    last_seen_at TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    revoked_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_bot_agent_tokens_hash
    ON bot_agent_tokens(token_hash);

CREATE TABLE IF NOT EXISTS bot_commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id INTEGER NOT NULL REFERENCES rdp_sessions(id) ON DELETE CASCADE,
    type TEXT NOT NULL CHECK (type IN ('deploy', 'start', 'stop', 'restart')),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivered', 'completed', 'failed')),
    error TEXT,
    created_at TEXT NOT NULL,
    delivered_at TEXT,
    completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_bot_commands_session
    ON bot_commands(session_id, status, id);

CREATE TABLE IF NOT EXISTS bot_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id INTEGER REFERENCES rdp_sessions(id) ON DELETE CASCADE,
    ts TEXT,
    stream TEXT NOT NULL DEFAULT 'stdout',
    line TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_bot_logs_user
    ON bot_logs(user_id, id);
