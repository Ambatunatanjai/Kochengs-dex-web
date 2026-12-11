-- Auto Restore terpisah dari snapshot persistent: bila nonaktif,
-- backup/snapshot tetap disimpan tetapi tidak dipulihkan otomatis
-- pada sesi RDP berikutnya. Default 1 mempertahankan perilaku lama
-- (pengguna existing dengan persistent aktif tetap auto-restore).
ALTER TABLE rdp_configs ADD COLUMN backup_auto_restore_enabled INTEGER NOT NULL DEFAULT 1;
ALTER TABLE rdp_configs ADD COLUMN backup_last_restore_at TEXT;
ALTER TABLE rdp_configs ADD COLUMN backup_last_restore_status TEXT;

-- Snapshot pilihan saat START (divalidasi backend, tidak berubah di
-- tengah sesi seperti durasi/auto-run).
ALTER TABLE rdp_sessions ADD COLUMN backup_auto_restore_enabled INTEGER NOT NULL DEFAULT 1;
