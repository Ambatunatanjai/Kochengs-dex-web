"""Backup & restore persistent data RDP di storage lokal panel.

Backup adalah salinan arsip zip persistent-data yang disimpan panel pada
storage server (bukan repository Git). Restore menyalin kembali salinan
tersebut sebagai arsip aktif; runner mengunduhnya lewat API agent.

Seluruh operasi dibatasi pada data milik pengguna yang login, dan ditolak
saat sesi RDP aktif (runner yang sedang berjalan dapat menulis snapshot
baru sehingga salinan harus konsisten).
"""

from __future__ import annotations

import re
import threading
import time
from datetime import timedelta
from typing import Any

from flask import current_app

from . import db, rdp, rdp_storage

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


def _config(user_id: int):
    config = rdp.get_config(user_id)
    if config is None:
        raise rdp.ConfigError("Konfigurasi RDP belum dibuat. Simpan konfigurasi terlebih dahulu di Settings.")
    return config


def _full_name(config) -> str:
    return f"{config['repo_owner']}/{config['repo_name']}"


def validate_backup_name(name: str) -> str:
    try:
        return rdp_storage.validate_backup_name(name)
    except ValueError as exc:
        raise rdp.ConfigError(str(exc)) from exc


def list_backups(user_id: int) -> dict[str, Any]:
    config = _config(user_id)
    backups = rdp_storage.list_backups(user_id)
    # UI hanya menampilkan 20 arsip terbaru; total tetap menghitung semua.
    visible = backups[:20]
    return {
        "full_name": _full_name(config),
        "directory": "backups",
        "backups": visible,
        "total_backups": len(backups),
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
    _config(user_id)
    try:
        result = rdp_storage.create_backup(user_id)
    except ValueError as exc:
        raise rdp.ConfigError(str(exc)) from exc
    name = str(result["name"])
    checksum = str(result.get("sha256") or "")
    db.add_activity(
        user_id,
        ("Backup otomatis dibuat" if automatic else "Backup data RDP dibuat")
        + f" ({name}, {result['size_bytes']} byte, sha256 {checksum[:12]}).",
        "success",
        "backup",
    )
    rdp.security_audit(user_id, "backup_created", f"name={name} files={result['file_count']} sha256={checksum[:16]}")
    rdp._oplog("RDP_BACKUP_CREATED", user_id, files=result["file_count"], size=result["size_bytes"])
    return result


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
    _config(user_id)
    try:
        result = rdp_storage.delete_backup(user_id, name)
    except ValueError as exc:
        raise rdp.ConfigError(str(exc)) from exc
    db.add_activity(user_id, f"Backup {name} dihapus permanen.", "warning", "backup")
    rdp.security_audit(user_id, "backup_deleted", f"name={name}")
    return result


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
    _config(user_id)
    try:
        result = rdp_storage.restore_backup(user_id, name)
    except ValueError as exc:
        raise rdp.ConfigError(str(exc)) from exc
    db.add_activity(
        user_id,
        f"Backup {name} dipulihkan ke storage panel ({result['restored_files']} file).",
        "success",
        "backup",
    )
    rdp.security_audit(user_id, "backup_restored", f"name={name} files={result['restored_files']}")
    rdp._oplog("RDP_BACKUP_RESTORED", user_id, files=result["restored_files"])
    return result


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
