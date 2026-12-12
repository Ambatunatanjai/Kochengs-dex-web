"""Penyimpanan arsip persistent data RDP di panel (bukan repository Git).

Runner GitHub Actions bersifat ephemeral. Data kerja RDP disimpan sebagai
satu arsip zip di storage lokal panel, lalu diunduh/diunggah oleh runner
lewat endpoint agent yang terautentikasi token sesi. Dengan cara ini data
pribadi, session WhatsApp, database, dan konfigurasi runtime tidak pernah
masuk commit — sehingga GitHub Secret Scanning / push protection tidak
dapat memblokir sesi, dan data pengguna tidak terekspos di repository.

Modul ini juga menjadi sumber backup/restore: backup adalah salinan arsip
utama pada saat tertentu, restore menyalin kembali salinan tersebut.
Semua path divalidasi anti zip-slip dan dibatasi ukuran/jumlah file.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import shutil
import threading
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import current_app

from . import db

ARCHIVE_NAME = "persistent-data.zip"
BACKUP_NAME_RE = re.compile(r"^backup-\d{8}-\d{6}(?:-\d+)?\.zip$")
ENTRY_PREFIX = "persistent-data/"
_operation_lock = threading.Lock()


def _config_int(name: str, default: int) -> int:
    try:
        value = int(current_app.config.get(name, default) or default)
    except (TypeError, ValueError):
        value = default
    return max(1, value)


def storage_root() -> Path:
    raw = str(current_app.config.get("RDP_STORAGE_ROOT", "") or "").strip()
    if raw:
        return Path(raw)
    return Path(current_app.root_path).parent / "database" / "rdp-storage"


def user_root(user_id: int) -> Path:
    return storage_root() / str(int(user_id))


def archive_path(user_id: int) -> Path:
    return user_root(user_id) / ARCHIVE_NAME


def backup_root(user_id: int) -> Path:
    return user_root(user_id) / "backups"


def max_bytes() -> int:
    return _config_int("PERSISTENT_MAX_MB", 100) * 1024 * 1024


def max_compressed_bytes() -> int:
    """Batas ukuran zip terkompresi (sedikit di atas batas isi agar
    data yang tidak terkompresi tidak ditolak hanya karena overhead)."""
    return max_bytes() + 4 * 1024 * 1024


def max_files() -> int:
    return _config_int("RDP_STORAGE_MAX_FILES", 5000)


def backup_hard_max_bytes() -> int:
    return _config_int("BACKUP_HARD_MAX_BYTES", 500 * 1024 * 1024)


def validate_backup_name(name: str) -> str:
    cleaned = str(name or "").strip()
    if not BACKUP_NAME_RE.match(cleaned):
        raise ValueError("Nama backup tidak valid.")
    return cleaned


def _normalize_entry(name: str) -> str:
    entry = str(name or "").replace("\\", "/").strip()
    if not entry or entry.endswith("/"):
        return ""
    if entry.startswith("/") or re.match(r"^[A-Za-z]:", entry):
        raise ValueError("Arsip berisi path absolut; unggahan ditolak.")
    parts = [part for part in entry.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise ValueError("Arsip berisi path traversal; unggahan ditolak.")
    normalized = "/".join(parts)
    if not normalized.startswith(ENTRY_PREFIX):
        raise ValueError("Arsip bukan arsip persistent-data yang valid (entri harus di bawah persistent-data/).")
    return normalized


def soft_compressed_limit(hard_limit: int) -> int:
    """Zip boleh lebih besar beberapa MB dari batas isi (overhead deflate)."""
    return int(hard_limit) + 4 * 1024 * 1024


def validate_archive(data: bytes, *, limit_bytes: int | None = None, limit_files: int | None = None) -> dict[str, Any]:
    """Validasi isi zip tanpa mengekstrak ke disk.

    Mengembalikan metadata file_count/size_bytes (uncompressed). Melempar
    ValueError bila arsip rusak, berisi path tidak aman, atau melebihi batas.
    """
    if not data:
        raise ValueError("Arsip persistent data kosong.")
    hard_limit = int(limit_bytes if limit_bytes is not None else max_bytes())
    file_limit = int(limit_files if limit_files is not None else max_files())
    if len(data) > soft_compressed_limit(hard_limit):
        raise ValueError(f"Ukuran arsip melebihi batas {hard_limit // (1024 * 1024)} MB.")
    count = 0
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                _normalize_entry(info.filename)
                count += 1
                if count > file_limit:
                    raise ValueError(f"Jumlah file dalam arsip melebihi batas {file_limit}.")
                total += int(info.file_size or 0)
                if total > hard_limit:
                    raise ValueError(
                        f"Ukuran isi arsip setelah ekstraksi melebihi batas {hard_limit // (1024 * 1024)} MB."
                    )
    except zipfile.BadZipFile as exc:
        raise ValueError("Arsip persistent data rusak atau bukan zip yang valid.") from exc
    if count == 0:
        raise ValueError("Arsip persistent data tidak berisi file.")
    return {"file_count": count, "size_bytes": total, "compressed_bytes": len(data)}


def _archive_metadata(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {
            "exists": False,
            "file_count": 0,
            "size_bytes": 0,
            "compressed_bytes": 0,
            "sha256": None,
            "updated_at": None,
        }
    count = 0
    total = 0
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                _normalize_entry(info.filename)
                count += 1
                total += int(info.file_size or 0)
    except (zipfile.BadZipFile, ValueError, OSError):
        # Arsip rusak tidak boleh dianggap tersimpan; laporkan sebagai tidak ada
        # agar UI tidak menampilkan angka palsu.
        return {
            "exists": False,
            "file_count": 0,
            "size_bytes": 0,
            "compressed_bytes": path.stat().st_size if path.exists() else 0,
            "sha256": None,
            "updated_at": None,
            "corrupt": True,
        }
    stat = path.stat()
    return {
        "exists": True,
        "file_count": count,
        "size_bytes": total,
        "compressed_bytes": stat.st_size,
        "sha256": _sha256_file(path),
        "updated_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(timespec="seconds"),
    }


def _sha256_file(path: Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def archive_metadata(user_id: int) -> dict[str, Any]:
    return _archive_metadata(archive_path(user_id))


def read_archive(user_id: int) -> bytes | None:
    path = archive_path(user_id)
    try:
        return path.read_bytes() if path.is_file() else None
    except OSError:
        return None


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}")
    try:
        with temp.open("wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        try:
            temp.unlink()
        except OSError:
            pass


def _update_db_metadata(user_id: int, info: dict[str, Any], *, sync: bool = True) -> None:
    now = db.iso()
    try:
        db.execute(
            "UPDATE rdp_configs SET persistent_file_count = ?, persistent_size_bytes = ?, "
            "persistent_last_sync_at = ?, persistent_updated_at = ?, "
            "persistent_size_checked_at = ? WHERE user_id = ?",
            (
                int(info.get("file_count") or 0),
                int(info.get("size_bytes") or 0),
                now if sync else None,
                now,
                now,
                int(user_id),
            ),
        )
    except Exception:
        # Runner tetap boleh menyimpan arsip walau DB sedang sibuk; metadata
        # akan dihitung ulang dari arsip pada refresh berikutnya.
        current_app.logger.warning("Gagal memperbarui metadata persistent user=%s", user_id)


def save_archive(user_id: int, data: bytes, *, sync: bool = True) -> dict[str, Any]:
    validate_archive(data)
    path = archive_path(user_id)
    _atomic_write(path, data)
    stored = _archive_metadata(path)
    _update_db_metadata(user_id, stored, sync=sync)
    return stored


def delete_archive(user_id: int) -> int:
    path = archive_path(user_id)
    previous = _archive_metadata(path)
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise ValueError(f"Arsip persistent tidak dapat dihapus: {exc}") from exc
    _update_db_metadata(
        user_id,
        {"file_count": 0, "size_bytes": 0},
        sync=False,
    )
    return int(previous.get("file_count") or 0)


def refresh_metadata(user_id: int) -> dict[str, Any]:
    info = _archive_metadata(archive_path(user_id))
    _update_db_metadata(user_id, info, sync=False)
    return info


def list_backups(user_id: int) -> list[dict[str, Any]]:
    root = backup_root(user_id)
    if not root.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for path in root.glob("backup-*.zip"):
        if not path.is_file() or not BACKUP_NAME_RE.match(path.name):
            continue
        stat = path.stat()
        items.append(
            {
                "name": path.name,
                "path": f"backups/{path.name}",
                "size_bytes": int(stat.st_size),
                "created_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(timespec="seconds"),
                "sha256": _sha256_file(path),
            }
        )
    items.sort(key=lambda item: item["created_at"] or "", reverse=True)
    return items


def create_backup(user_id: int) -> dict[str, Any]:
    if not _operation_lock.acquire(blocking=False):
        raise ValueError("Operasi backup lain sedang berjalan. Coba lagi sebentar.")
    try:
        data = read_archive(user_id)
        if data is None:
            raise ValueError(
                "Belum ada data tersimpan di storage panel. Aktifkan penyimpanan data dan jalankan sesi RDP terlebih dahulu."
            )
        info = validate_archive(data, limit_bytes=backup_hard_max_bytes())
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        root = backup_root(user_id)
        root.mkdir(parents=True, exist_ok=True)
        existing = {path.name for path in root.glob("backup-*.zip")}
        name = f"backup-{stamp}.zip"
        suffix = 1
        while name in existing:
            suffix += 1
            name = f"backup-{stamp}-{suffix}.zip"
        _atomic_write(root / name, data)
        checksum = hashlib.sha256(data).hexdigest()
        return {
            "name": name,
            "size_bytes": len(data),
            "file_count": int(info["file_count"]),
            "sha256": checksum,
        }
    finally:
        _operation_lock.release()


def restore_backup(user_id: int, name: str) -> dict[str, Any]:
    if not _operation_lock.acquire(blocking=False):
        raise ValueError("Operasi backup lain sedang berjalan. Coba lagi sebentar.")
    try:
        name = validate_backup_name(name)
        path = backup_root(user_id) / name
        if not path.is_file():
            raise ValueError("Backup tersebut tidak ditemukan di storage panel.")
        if path.stat().st_size > backup_hard_max_bytes():
            raise ValueError("Ukuran arsip backup melebihi batas maksimum restore.")
        data = path.read_bytes()
        info = save_archive(user_id, data)
        return {"name": name, "restored_files": int(info["file_count"])}
    finally:
        _operation_lock.release()


def delete_backup(user_id: int, name: str) -> dict[str, Any]:
    if not _operation_lock.acquire(blocking=False):
        raise ValueError("Operasi backup lain sedang berjalan. Coba lagi sebentar.")
    try:
        name = validate_backup_name(name)
        path = backup_root(user_id) / name
        if not path.is_file():
            raise ValueError("Backup tersebut tidak ditemukan di storage panel.")
        try:
            path.unlink()
        except OSError as exc:
            raise ValueError(f"Backup tidak dapat dihapus: {exc}") from exc
        return {"name": name, "deleted": True}
    finally:
        _operation_lock.release()


def purge_backups(user_id: int) -> None:
    """Hapus seluruh salinan backup milik satu pengguna (reset data)."""
    root = backup_root(user_id)
    if root.exists():
        shutil.rmtree(root, ignore_errors=True)


def purge_user_storage(user_id: int) -> None:
    """Hapus seluruh arsip + backup milik satu pengguna (dipakai admin/tests)."""
    root = user_root(user_id)
    if root.exists():
        shutil.rmtree(root, ignore_errors=True)
