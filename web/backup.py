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

import hashlib
import io
import re
import threading
import time
import zipfile
from datetime import datetime, timedelta, timezone
from typing import Any

from flask import current_app

from . import db, rdp
from .github import GitHubError

BACKUP_NAME_RE = re.compile(r"^backup-\d{8}-\d{6}(?:-\d+)?\.zip$")
# Preset interval auto-backup dalam menit; custom di luar preset diterima
# selama dalam rentang wajar infrastruktur (1 menit s.d. 7 hari). Backup
# yang lebih lama dari ini tidak masuk akal untuk data RDP yang berubah.
AUTO_INTERVAL_PRESETS_MINUTES = (5, 10, 15, 30, 60, 120, 360, 720, 1440)
AUTO_INTERVAL_MIN_MINUTES = 1
AUTO_INTERVAL_MAX_MINUTES = 10080
AUTO_INTERVALS_HOURS = (6, 12, 24, 48, 168)  # kompatibilitas pembaca lama
# Satu operasi backup/restore/hapus per proses dalam satu waktu; scheduler
# dan klik manual tidak boleh berjalan bersamaan untuk data yang sama.
_operation_lock = threading.Lock()
_auto_next_check: dict[int, float] = {}


def _col(row, name, default=None):
    return rdp._col(row, name, default)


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


def create_backup(user_id: int, automatic: bool = False) -> dict[str, Any]:
    if not _operation_lock.acquire(blocking=False):
        raise rdp.ConfigError("Operasi backup lain sedang berjalan. Coba lagi sebentar.")
    try:
        return _create_backup_locked(user_id, automatic=automatic)
    finally:
        _operation_lock.release()


def _create_backup_locked(user_id: int, automatic: bool = False) -> dict[str, Any]:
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
    checksum = hashlib.sha256(payload).hexdigest()
    client.upload_files(full_name, {f"{_backup_dir()}/{name}": payload}, "Kochengsdex: backup persistent RDP data")
    db.add_activity(
        user_id,
        ("Backup otomatis dibuat" if automatic else "Backup data RDP dibuat")
        + f" ({name}, {len(payload)} byte, sha256 {checksum[:12]}).",
        "success",
        "backup",
    )
    rdp.security_audit(user_id, "backup_created", f"name={name} files={len(blobs)} sha256={checksum[:16]}")
    rdp._oplog("RDP_BACKUP_CREATED", user_id, files=len(blobs), size=len(payload))
    return {"name": name, "size_bytes": len(payload), "file_count": len(blobs), "sha256": checksum}


def delete_backup(user_id: int, name: str) -> dict[str, Any]:
    if not _operation_lock.acquire(blocking=False):
        raise rdp.ConfigError("Operasi backup lain sedang berjalan. Coba lagi sebentar.")
    try:
        return _delete_backup_locked(user_id, name)
    finally:
        _operation_lock.release()


def _delete_backup_locked(user_id: int, name: str) -> dict[str, Any]:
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
    if not _operation_lock.acquire(blocking=False):
        raise rdp.ConfigError("Operasi backup lain sedang berjalan. Coba lagi sebentar.")
    try:
        return _restore_backup_locked(user_id, name)
    finally:
        _operation_lock.release()


def _restore_backup_locked(user_id: int, name: str) -> dict[str, Any]:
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


def _interval_label(minutes: int) -> str:
    if minutes < 60:
        return f"{minutes} menit"
    if minutes % 1440 == 0:
        return f"{minutes // 1440} hari"
    if minutes % 60 == 0:
        return f"{minutes // 60} jam"
    return f"{minutes} menit"


def _stored_interval_minutes(config, user_id: int) -> int:
    if config is None:
        return 1440
    minutes = _col(config, "backup_auto_interval_minutes")
    if minutes:
        return int(minutes)
    hours = int(_col(config, "backup_auto_interval_hours", 24) or 24)
    return hours * 60


def _parse_interval_minutes(raw, data: dict[str, Any]) -> int:
    """Validasi ketat interval menit: preset, custom, atau angka 1..10080.

    Mode custom HANYA bila nilai interval itu sendiri adalah "custom"
    (atau interval kosong dengan custom terisi). Keberadaan key
    ``custom_minutes`` kosong dari form tidak boleh menimpa preset —
    itulah akar bug "harus berupa angka menit yang valid" pada semua
    pilihan preset melalui UI.
    """
    if isinstance(raw, str) and raw.strip().lower() == "custom":
        raw = data.get("custom_minutes", data.get("custom", ""))
    elif (raw is None or (isinstance(raw, str) and raw.strip() == "")) and str(
        data.get("custom_minutes", "")
    ).strip() != "":
        raw = data["custom_minutes"]
    if isinstance(raw, bool):
        raise rdp.ConfigError("Interval backup otomatis harus berupa jumlah menit yang valid.")
    if isinstance(raw, float):
        if raw != int(raw):
            raise rdp.ConfigError("Interval backup otomatis harus jumlah menit bulat yang valid.")
        raw = int(raw)
    text = str(raw).strip()
    if not re.fullmatch(r"-?\d+", text):
        raise rdp.ConfigError("Interval backup otomatis harus berupa angka menit yang valid.")
    minutes = int(text)
    if minutes < AUTO_INTERVAL_MIN_MINUTES or minutes > AUTO_INTERVAL_MAX_MINUTES:
        raise rdp.ConfigError(
            f"Interval backup otomatis harus antara {AUTO_INTERVAL_MIN_MINUTES} dan "
            f"{AUTO_INTERVAL_MAX_MINUTES} menit (maksimal 7 hari)."
        )
    return minutes


def backup_preferences(user_id: int) -> dict[str, Any]:
    config = rdp.get_config(user_id)
    minutes = _stored_interval_minutes(config, user_id)
    return {
        "auto_enabled": bool(_col(config, "backup_auto_enabled", 0)) if config else False,
        "auto_restore_enabled": bool(_col(config, "backup_auto_restore_enabled", 1)) if config else True,
        "last_restore_at": _col(config, "backup_last_restore_at") if config else None,
        "last_restore_status": _col(config, "backup_last_restore_status") if config else None,
        "interval_minutes": minutes,
        "interval_label": _interval_label(minutes),
        "is_custom": minutes not in AUTO_INTERVAL_PRESETS_MINUTES,
        "presets": [{"minutes": m, "label": _interval_label(m)} for m in AUTO_INTERVAL_PRESETS_MINUTES],
        "last_auto_at": _col(config, "backup_auto_last_at") if config else None,
        "last_status": _col(config, "backup_auto_last_status") if config else None,
        "last_error": _col(config, "backup_auto_last_error") if config else None,
        # Kompatibilitas pembaca lama.
        "interval_hours": minutes // 60,
        "intervals": list(AUTO_INTERVALS_HOURS),
    }


def set_backup_preferences(user_id: int, data: dict[str, Any] | None) -> dict[str, Any]:
    data = data if isinstance(data, dict) else {}
    config = _config(user_id)
    enabled = bool(_col(config, "backup_auto_enabled", 0))
    if "enabled" in data or "auto_enabled" in data:
        raw = data.get("enabled", data.get("auto_enabled"))
        enabled = raw if isinstance(raw, bool) else str(raw).strip().lower() in {"1", "true", "on", "yes"}
    auto_restore = bool(_col(config, "backup_auto_restore_enabled", 1))
    if "auto_restore_enabled" in data or "restore_enabled" in data:
        raw_restore = data.get("auto_restore_enabled", data.get("restore_enabled"))
        auto_restore = (
            raw_restore
            if isinstance(raw_restore, bool)
            else str(raw_restore).strip().lower() in {"1", "true", "on", "yes"}
        )
    minutes = _stored_interval_minutes(config, user_id)
    if "interval_minutes" in data and data.get("interval_minutes") not in (None, ""):
        minutes = _parse_interval_minutes(data["interval_minutes"], data)
    elif "custom_minutes" in data and str(data.get("custom_minutes", "")).strip() != "":
        minutes = _parse_interval_minutes("custom", data)
    elif "interval_hours" in data and data.get("interval_hours") not in (None, ""):
        # Jalur lama berbasis jam (tetap diterima API lama).
        try:
            hours = int(data["interval_hours"])
        except (TypeError, ValueError) as exc:
            raise rdp.ConfigError("Interval backup otomatis tidak valid.") from exc
        minutes = _parse_interval_minutes(hours * 60, {})
    db.execute(
        "UPDATE rdp_configs SET backup_auto_enabled = ?, backup_auto_interval_minutes = ?, "
        "backup_auto_interval_hours = ?, backup_auto_restore_enabled = ? WHERE user_id = ?",
        (
            1 if enabled else 0,
            minutes,
            max(1, minutes // 60) if minutes >= 60 else 1,
            1 if auto_restore else 0,
            user_id,
        ),
    )
    # Perubahan langsung diterapkan scheduler: bersihkan throttle proses ini.
    _auto_next_check.pop(user_id, None)
    rdp.security_audit(
        user_id,
        "backup_auto_toggled",
        f"enabled={enabled} interval_minutes={minutes} auto_restore={auto_restore}",
    )
    return backup_preferences(user_id)


def _record_auto_result(user_id: int, ok: bool, error: str | None = None) -> None:
    try:
        db.execute(
            "UPDATE rdp_configs SET backup_auto_last_status = ?, backup_auto_last_error = ? WHERE user_id = ?",
            ("success" if ok else "failed", (error or "")[:500] or None, user_id),
        )
    except Exception:  # pragma: no cover - pencatatan tidak boleh menggagalkan backup
        pass


def maybe_auto_backups(limit: int = 2) -> list[str]:
    """Buat backup otomatis untuk pengguna yang mengaktifkannya (scheduler).

    Throttle per proses 1 jam per pengguna + klaim atomik DB berdasarkan
    backup_auto_last_at, sehingga tidak ada pembuatan ganda walau banyak
    worker. Sesi aktif dilewati tanpa mengklaim (dicoba lagi pemeriksaan
    berikutnya). Kegagalan dicatat di log server; tidak mengganggu tick lain.
    """
    created: list[str] = []
    rows = db.query_all(
        "SELECT user_id, backup_auto_interval_minutes, backup_auto_interval_hours, backup_auto_last_at "
        "FROM rdp_configs WHERE backup_auto_enabled = 1 ORDER BY user_id LIMIT ?",
        (max(1, int(limit)) * 3,),
    )
    now_mono = time.monotonic()
    for row in rows:
        if len(created) >= limit:
            break
        user_id = int(row["user_id"])
        interval_minutes = _stored_interval_minutes(row, user_id)
        # Throttle pemeriksaan mengikuti interval (maks 1 jam): interval
        # 5 menit diperiksa tiap ~5 menit, bukan tertunda satu jam.
        if _auto_next_check.get(user_id, 0.0) > now_mono:
            continue
        _auto_next_check[user_id] = now_mono + min(3600, max(60, interval_minutes * 60))
        if rdp._active_session_for(user_id):
            continue  # tidak mengganggu aktivitas RDP; dicoba pemeriksaan berikut
        if _operation_lock.locked():
            continue  # operasi backup lain sedang berjalan; jangan ditumpuk
        cutoff = db.iso(db.utcnow() - timedelta(minutes=max(1, interval_minutes)))
        cursor = db.execute(
            "UPDATE rdp_configs SET backup_auto_last_at = ? WHERE user_id = ? "
            "AND (backup_auto_last_at IS NULL OR backup_auto_last_at <= ?)",
            (db.iso(), user_id, cutoff),
        )
        if not cursor.rowcount:
            continue
        try:
            result = create_backup(user_id, automatic=True)
            _record_auto_result(user_id, True)
            created.append(result["name"])
        except rdp.ConfigError as exc:
            if "sedang berjalan" not in str(exc):
                _record_auto_result(user_id, False, str(exc))
            continue
        except Exception as exc:
            current_app.logger.warning("Backup otomatis gagal user=%s", user_id)
            _record_auto_result(user_id, False, f"{type(exc).__name__}: {exc}")
            continue
    return created
