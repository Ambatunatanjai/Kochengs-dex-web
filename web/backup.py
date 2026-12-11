"""Backup & restore persistent data RDP melalui repository GitHub pengguna.

Backup adalah arsip zip dari seluruh folder ``persistent-data/`` yang
disimpan panel ke ``backups/`` pada repository milik pengguna itu sendiri
(media simpan satu-satunya yang tahan lama pada arsitektur runner GitHub
ephemeral). Restore mengekstrak arsip kembali ke ``persistent-data/``
setelah validasi path anti zip-slip dan batas ukuran/jumlah file.

Seluruh operasi dibatasi pada repository milik pengguna yang login, dan
ditolak saat sesi RDP aktif (runner yang sedang berjalan dapat menulis
snapshot baru sehingga salinan harus konsisten).
"""

from __future__ import annotations

import io
import re
import zipfile
from datetime import datetime, timezone
from typing import Any

from flask import current_app

from . import db, rdp
from .github import GitHubError

BACKUP_NAME_RE = re.compile(r"^backup-\d{8}-\d{6}(?:-\d+)?\.zip$")


def _backup_dir() -> str:
    return str(current_app.config.get("BACKUP_DIR", "backups") or "backups").strip("/")


def _persistent_dir() -> str:
    return str(current_app.config.get("PERSISTENT_DIR", "persistent-data") or "persistent-data").strip("/")


def _hard_max_bytes() -> int:
    return int(current_app.config.get("BACKUP_HARD_MAX_BYTES", 500 * 1024 * 1024) or 500 * 1024 * 1024)


def _max_files() -> int:
    return int(current_app.config.get("BACKUP_MAX_FILES", 2000) or 2000)


def _config(user_id: int):
    config = rdp.get_config(user_id)
    if config is None:
        raise rdp.ConfigError("Konfigurasi RDP belum dibuat. Simpan konfigurasi terlebih dahulu di Settings.")
    return config


def _full_name(config) -> str:
    return f"{config['repo_owner']}/{config['repo_name']}"


def validate_backup_name(name: str) -> str:
    cleaned = str(name or "").strip()
    if not BACKUP_NAME_RE.match(cleaned):
        raise rdp.ConfigError("Nama backup tidak valid.")
    return cleaned


def _backup_entries(client, full_name: str) -> list[dict[str, Any]]:
    prefix = _backup_dir() + "/"
    try:
        entries, _truncated = client.get_tree_recursive(full_name)
    except GitHubError as exc:
        if exc.status == 404:
            return []
        raise
    blobs = [
        entry for entry in entries if entry.get("type") == "blob" and str(entry.get("path", "")).startswith(prefix)
    ]
    blobs.sort(key=lambda e: str(e.get("path", "")), reverse=True)
    return blobs


def _commit_datetime(client, full_name: str, path: str) -> str | None:
    try:
        commits = client.list_commits_for_path(full_name, path, per_page=1)
    except Exception:
        return None
    if not commits:
        return None
    commit = (commits[0] or {}).get("commit") or {}
    for source in (commit.get("committer"), commit.get("author")):
        date = (source or {}).get("date")
        if date:
            return str(date)
    return None


def list_backups(user_id: int) -> dict[str, Any]:
    config = _config(user_id)
    full_name = _full_name(config)
    client = rdp.client_for_user(user_id)
    entries = _backup_entries(client, full_name)
    backups: list[dict[str, Any]] = []
    for entry in entries[:20]:
        path = str(entry.get("path", ""))
        name = path.split("/")[-1]
        try:
            size = int(entry.get("size") or 0)
        except (TypeError, ValueError):
            size = 0
        backups.append(
            {
                "name": name,
                "path": path,
                "size_bytes": size,
                "created_at": _commit_datetime(client, full_name, path),
                "sha": entry.get("sha"),
            }
        )
    return {
        "full_name": full_name,
        "directory": _backup_dir(),
        "backups": backups,
        "total_backups": len(entries),
        "total_bytes": sum(item["size_bytes"] for item in backups),
        "session_active": bool(rdp._active_session_for(user_id)),
    }


def _reject_if_session_active(user_id: int) -> None:
    if rdp._active_session_for(user_id):
        raise rdp.ActiveSessionError(
            "Hentikan sesi RDP aktif terlebih dahulu sebelum membuat/memulihkan/menghapus backup."
        )


def create_backup(user_id: int) -> dict[str, Any]:
    _reject_if_session_active(user_id)
    config = _config(user_id)
    full_name = _full_name(config)
    client = rdp.client_for_user(user_id)
    blobs, truncated = rdp._persistent_entries(client, full_name)
    if truncated:
        raise rdp.ConfigError(
            "Data tersimpan terlalu banyak untuk di-backup sekaligus. Persempit isi persistent-data/ lalu coba lagi."
        )
    if not blobs:
        raise rdp.ConfigError(
            "Belum ada data tersimpan di persistent-data/. Aktifkan penyimpanan data dan jalankan sesi RDP terlebih dahulu."
        )
    if len(blobs) > _max_files():
        raise rdp.ConfigError(f"Jumlah file tersimpan ({len(blobs)}) melebihi batas backup ({_max_files()}).")

    buffer = io.BytesIO()
    total = 0
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for entry in blobs:
            path = str(entry.get("path", ""))
            data = client.get_file_bytes(full_name, path)
            if data is None:
                raise rdp.ConfigError(f"File '{path}' tidak dapat dibaca dari repository untuk backup.")
            total += len(data)
            if total > _hard_max_bytes():
                raise rdp.ConfigError("Ukuran data tersimpan melebihi batas maksimum backup.")
            archive.writestr(path, data)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    existing = {str(e.get("path", "")).split("/")[-1] for e in _backup_entries(client, full_name)}
    name = f"backup-{stamp}.zip"
    suffix = 1
    while name in existing:
        suffix += 1
        name = f"backup-{stamp}-{suffix}.zip"

    payload = buffer.getvalue()
    client.upload_files(full_name, {f"{_backup_dir()}/{name}": payload}, "Kochengsdex: backup persistent RDP data")
    db.add_activity(user_id, f"Backup data RDP dibuat ({name}, {len(payload)} byte).", "success", "backup")
    rdp.security_audit(user_id, "backup_created", f"name={name} files={len(blobs)}")
    rdp._oplog("RDP_BACKUP_CREATED", user_id, files=len(blobs), size=len(payload))
    return {"name": name, "size_bytes": len(payload), "file_count": len(blobs)}


def delete_backup(user_id: int, name: str) -> dict[str, Any]:
    _reject_if_session_active(user_id)
    name = validate_backup_name(name)
    config = _config(user_id)
    full_name = _full_name(config)
    client = rdp.client_for_user(user_id)
    path = f"{_backup_dir()}/{name}"
    entry = next((e for e in _backup_entries(client, full_name) if str(e.get("path")) == path), None)
    if entry is None:
        raise rdp.ConfigError("Backup tersebut tidak ditemukan di repository Anda.")
    client.delete_file(full_name, path, str(entry.get("sha", "")), "Kochengsdex: hapus backup RDP")
    remaining = [e for e in _backup_entries(client, full_name) if str(e.get("path")) == path]
    if remaining:
        raise rdp.ConfigError("Backup belum terhapus dari repository. Coba lagi beberapa saat.")
    db.add_activity(user_id, f"Backup {name} dihapus permanen.", "warning", "backup")
    rdp.security_audit(user_id, "backup_deleted", f"name={name}")
    return {"name": name, "deleted": True}


def restore_backup(user_id: int, name: str) -> dict[str, Any]:
    _reject_if_session_active(user_id)
    name = validate_backup_name(name)
    config = _config(user_id)
    full_name = _full_name(config)
    client = rdp.client_for_user(user_id)
    path = f"{_backup_dir()}/{name}"
    data = client.get_file_bytes(full_name, path)
    if data is None:
        raise rdp.ConfigError("Backup tersebut tidak ditemukan di repository Anda.")
    if len(data) > _hard_max_bytes():
        raise rdp.ConfigError("Ukuran arsip backup melebihi batas maksimum restore.")

    prefix = _persistent_dir() + "/"
    files: dict[str, bytes] = {}
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                arcname = info.filename.replace("\\", "/")
                # Anti zip-slip: hanya entri di bawah persistent-data/ yang
                # diizinkan, tanpa path absolut atau traversal.
                if (
                    arcname.startswith("/")
                    or arcname.startswith("../")
                    or "/../" in arcname
                    or ".." in arcname.split("/")
                ):
                    raise rdp.ConfigError("Arsip backup berisi path tidak aman; restore dibatalkan.")
                if not arcname.startswith(prefix):
                    raise rdp.ConfigError("Arsip backup bukan arsip persistent-data yang valid; restore dibatalkan.")
                if len(files) >= _max_files():
                    raise rdp.ConfigError("Jumlah file dalam arsip melebihi batas restore.")
                content = archive.read(info.filename)
                total += len(content)
                if total > _hard_max_bytes():
                    raise rdp.ConfigError("Ukuran isi arsip backup melebihi batas maksimum restore.")
                files[arcname] = content
    except zipfile.BadZipFile as exc:
        raise rdp.ConfigError("File backup rusak atau bukan arsip zip yang valid.") from exc
    if not files:
        raise rdp.ConfigError("Arsip backup kosong; tidak ada yang dipulihkan.")

    client.upload_files(full_name, files, f"Kochengsdex: restore backup {name}")
    db.add_activity(user_id, f"Backup {name} dipulihkan ke persistent-data/ ({len(files)} file).", "success", "backup")
    rdp.security_audit(user_id, "backup_restored", f"name={name} files={len(files)}")
    rdp._oplog("RDP_BACKUP_RESTORED", user_id, files=len(files))
    return {"name": name, "restored_files": len(files)}
