-- Preferensi sesi per pengguna, snapshot resource runner, dan cache ukuran
-- storage yang diperbarui berkala oleh scheduler backend. Semua aditif.

-- Preferensi durasi/auto-run yang disimpan dari halaman RDP dan dipakai
-- semua START berikutnya bila klien tidak mengirim pilihan eksplisit.
ALTER TABLE rdp_configs ADD COLUMN preferred_duration_minutes INTEGER;
ALTER TABLE rdp_configs ADD COLUMN preferred_auto_run_enabled INTEGER NOT NULL DEFAULT 0;

-- Cache ukuran storage (diperbarui scheduler; bukan angka statis).
ALTER TABLE rdp_configs ADD COLUMN persistent_size_checked_at TEXT;
ALTER TABLE rdp_configs ADD COLUMN repo_size_kb INTEGER;
ALTER TABLE rdp_configs ADD COLUMN repo_size_checked_at TEXT;

-- Snapshot resource runner terakhir yang dilaporkan sesi (CPU/RAM/disk).
ALTER TABLE rdp_sessions ADD COLUMN runner_cpu_load_percent REAL;
ALTER TABLE rdp_sessions ADD COLUMN runner_cpu_count INTEGER;
ALTER TABLE rdp_sessions ADD COLUMN runner_ram_total_bytes INTEGER;
ALTER TABLE rdp_sessions ADD COLUMN runner_ram_free_bytes INTEGER;
ALTER TABLE rdp_sessions ADD COLUMN runner_disk_total_bytes INTEGER;
ALTER TABLE rdp_sessions ADD COLUMN runner_disk_free_bytes INTEGER;
ALTER TABLE rdp_sessions ADD COLUMN runner_metrics_at TEXT;
