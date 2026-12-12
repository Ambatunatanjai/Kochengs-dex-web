-- Bot Manager multi-project: setiap project memiliki runtime sendiri.
-- bot_configs tetap menjadi konfigurasi project AKTIF per pengguna
-- (project_id menunjuk baris bot_projects yang aktif). Project lama
-- (sebelum migrasi ini) di-seed sebagai project default oleh aplikasi
-- dan tetap memakai direktori storage lama --/project sampai project
-- kedua dibuat, tanpa memindahkan data apa pun saat migrasi.

CREATE TABLE IF NOT EXISTS bot_projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT,
    runtime TEXT NOT NULL DEFAULT 'auto' CHECK (runtime IN ('auto', 'node', 'python')),
    node_version INTEGER,
    python_version TEXT,
    entry_point TEXT,
    auto_start INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_bot_projects_user
    ON bot_projects(user_id, id);

ALTER TABLE bot_configs ADD COLUMN project_id INTEGER;
