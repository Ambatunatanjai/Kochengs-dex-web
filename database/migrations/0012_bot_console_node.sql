-- Bot Manager: console interaktif (stdin), pilihan versi Node.js per bot,
-- dan metrik memori persen. Semua aditif; aman untuk DB lama.
-- node_version NULL = otomatis (engines/PATH runner). Nilai 20..25 adalah
-- major Node.js yang dipilih pengguna untuk botnya sendiri.

ALTER TABLE bot_configs ADD COLUMN node_version INTEGER;
ALTER TABLE bot_configs ADD COLUMN bot_mem_percent REAL;

CREATE TABLE IF NOT EXISTS bot_stdin_queue (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id INTEGER NOT NULL REFERENCES rdp_sessions(id) ON DELETE CASCADE,
    text TEXT NOT NULL,
    created_at TEXT NOT NULL,
    delivered_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_bot_stdin_session
    ON bot_stdin_queue(session_id, delivered_at, id);
