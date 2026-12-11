-- Durasi sesi per-run, auto-run backend, dan persistent RDP storage.
-- Semua perubahan aditif: sesi/config lama tetap berfungsi dengan default
-- aman (auto-run nonaktif, persistent nonaktif, durasi per-run NULL berarti
-- memakai durasi dari konfigurasi seperti sebelumnya).

-- Preferensi persistent storage per pengguna (di rdp_configs).
ALTER TABLE rdp_configs ADD COLUMN persistent_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE rdp_configs ADD COLUMN persistent_storage_id TEXT;
ALTER TABLE rdp_configs ADD COLUMN persistent_updated_at TEXT;
ALTER TABLE rdp_configs ADD COLUMN persistent_last_sync_at TEXT;
ALTER TABLE rdp_configs ADD COLUMN persistent_file_count INTEGER;
ALTER TABLE rdp_configs ADD COLUMN persistent_size_bytes INTEGER;

-- Pilihan durasi & auto-run yang melekat pada sesi (snapshot saat RUN,
-- divalidasi backend, tidak dapat diubah dari browser di tengah sesi).
ALTER TABLE rdp_sessions ADD COLUMN duration_minutes INTEGER;
ALTER TABLE rdp_sessions ADD COLUMN auto_run_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE rdp_sessions ADD COLUMN auto_run_state TEXT NOT NULL DEFAULT 'disabled';
ALTER TABLE rdp_sessions ADD COLUMN auto_run_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE rdp_sessions ADD COLUMN auto_run_next_at TEXT;
ALTER TABLE rdp_sessions ADD COLUMN auto_run_last_error TEXT;
ALTER TABLE rdp_sessions ADD COLUMN restart_attempt INTEGER NOT NULL DEFAULT 0;
ALTER TABLE rdp_sessions ADD COLUMN parent_session_id INTEGER REFERENCES rdp_sessions(id) ON DELETE SET NULL;
ALTER TABLE rdp_sessions ADD COLUMN persistent_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE rdp_sessions ADD COLUMN persistent_storage_id TEXT;
ALTER TABLE rdp_sessions ADD COLUMN expiry_baselined INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_rdp_sessions_autorun
    ON rdp_sessions(auto_run_enabled, auto_run_state, auto_run_next_at);
