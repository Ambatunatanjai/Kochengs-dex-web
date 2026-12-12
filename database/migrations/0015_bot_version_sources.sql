-- Bot Manager: sumber hasil deteksi versi runtime per project.
-- NULL = belum ada deteksi; 'manual' = dipilih pengguna;
-- 'file:<label>' = terdeteksi dari file project; 'default' = default sistem.

ALTER TABLE bot_configs ADD COLUMN version_source_node TEXT;
ALTER TABLE bot_configs ADD COLUMN version_source_python TEXT;
ALTER TABLE bot_projects ADD COLUMN version_source_node TEXT;
ALTER TABLE bot_projects ADD COLUMN version_source_python TEXT;
