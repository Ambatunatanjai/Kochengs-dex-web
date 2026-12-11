-- Interval backup otomatis kini dalam menit (preset 5..1440 + custom),
-- beserta status hasil percobaan otomatis terakhir untuk ditampilkan.
ALTER TABLE rdp_configs ADD COLUMN backup_auto_interval_minutes INTEGER NOT NULL DEFAULT 1440;
UPDATE rdp_configs SET backup_auto_interval_minutes = backup_auto_interval_hours * 60
    WHERE backup_auto_interval_hours IS NOT NULL AND backup_auto_interval_hours > 0;
ALTER TABLE rdp_configs ADD COLUMN backup_auto_last_status TEXT;
ALTER TABLE rdp_configs ADD COLUMN backup_auto_last_error TEXT;
