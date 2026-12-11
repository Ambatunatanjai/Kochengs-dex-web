-- Preferensi backup otomatis per pengguna (dijadwalkan scheduler backend).
ALTER TABLE rdp_configs ADD COLUMN backup_auto_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE rdp_configs ADD COLUMN backup_auto_interval_hours INTEGER NOT NULL DEFAULT 24;
ALTER TABLE rdp_configs ADD COLUMN backup_auto_last_at TEXT;
