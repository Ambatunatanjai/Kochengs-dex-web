-- Bot Manager: status instalasi dependency tersimpan persisten.
-- Progres yang sebelumnya hanya hidup sebagai baris log sesaat kini
-- disimpan per pengguna sehingga tetap tampil setelah halaman direfresh,
-- pengguna login kembali, atau proses Runner terputus di tengah jalan.
-- deps_grace_minutes mencatat total perpanjangan sesi yang sudah diberikan
-- untuk instalasi yang masih berjalan (batas keras di endpoint grace).
-- Semua aditif; aman untuk DB lama.

ALTER TABLE bot_configs ADD COLUMN deps_status TEXT;
ALTER TABLE bot_configs ADD COLUMN deps_runtime TEXT;
ALTER TABLE bot_configs ADD COLUMN deps_done_packages INTEGER;
ALTER TABLE bot_configs ADD COLUMN deps_total_packages INTEGER;
ALTER TABLE bot_configs ADD COLUMN deps_percent INTEGER;
ALTER TABLE bot_configs ADD COLUMN deps_current_package TEXT;
ALTER TABLE bot_configs ADD COLUMN deps_elapsed_s INTEGER;
ALTER TABLE bot_configs ADD COLUMN deps_eta_s INTEGER;
ALTER TABLE bot_configs ADD COLUMN deps_exit_code INTEGER;
ALTER TABLE bot_configs ADD COLUMN deps_error TEXT;
ALTER TABLE bot_configs ADD COLUMN deps_started_at TEXT;
ALTER TABLE bot_configs ADD COLUMN deps_updated_at TEXT;
ALTER TABLE bot_configs ADD COLUMN deps_grace_minutes INTEGER NOT NULL DEFAULT 0;
