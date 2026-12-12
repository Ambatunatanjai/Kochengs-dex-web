-- Bot Manager: nama project, versi Python per bot, dan pengakuan
-- ketidaksesuaian runtime terdeteksi. Semua aditif; aman untuk DB lama.
-- runtime_ack=1 berarti pengguna memilih "Keep" pada peringatan mismatch
-- (runtime pilihan tidak diganti otomatis).

ALTER TABLE bot_configs ADD COLUMN project_name TEXT;
ALTER TABLE bot_configs ADD COLUMN python_version TEXT;
ALTER TABLE bot_configs ADD COLUMN runtime_ack INTEGER NOT NULL DEFAULT 0;
