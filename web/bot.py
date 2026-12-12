"""Bot Manager: file project bot (storage lokal panel) + Kocheng Runner.

File project disimpan di persistent storage LOKAL panel
(``BOT_STORAGE_ROOT/<user_id>/project``), BUKAN di GitHub. Alasannya:
project bot nyata berisi ``.env``/token yang ditolak GitHub Secret
Scanning saat dikirim via Git Data/Contents API. File Manager web
beroperasi langsung pada filesystem lokal tersebut (terisolasi per
user_id, anti path-traversal). Deploy mengirim file dari panel ke
Kocheng Runner melalui endpoint agent terautentikasi (manifest +
download per file dengan verifikasi SHA-256); GitHub hanya dipakai
untuk provisioning RDP seperti sebelumnya.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import shutil
import threading
import zipfile
from contextlib import contextmanager
from functools import wraps
from pathlib import Path
from typing import Any, Callable

from flask import (
    Blueprint,
    current_app,
    g,
    jsonify,
    render_template,
    request,
    send_file,
)

from . import agent_tokens, db, rdp, rdp_storage, security
from .crypto import EncryptionError
from .extensions import limiter
from .github import GitHubError

bp = Blueprint("bot", __name__)

PROJECT_SUBDIR = "kochengsdex-data/bot-project"  # legacy di repo (migrasi saja)
BOT_STATUSES = {"offline", "starting", "running", "stopping", "restarting", "crashed", "error"}
COMMAND_TYPES = {"deploy", "start", "stop", "restart"}
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_SENSITIVE_PATTERNS = (
    re.compile(r"^\.env($|\.)"),
    re.compile(r"(^id_rsa|id_ed25519|\.(pem|key|p12|pfx)$)"),
    re.compile(r"(secret|credential|token)", re.IGNORECASE),
    re.compile(r"(^session\.|session\.json$)"),
)


def api_errors(view: Callable) -> Callable:
    @wraps(view)
    def wrapped(*args, **kwargs):
        try:
            return view(*args, **kwargs)
        except rdp.ActiveSessionError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 409
        except rdp.ConfigError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        except GitHubError as exc:
            code = 502 if exc.status >= 500 or not exc.status else (401 if exc.status == 401 else 400)
            return jsonify({"ok": False, "error": str(exc)}), code
        except EncryptionError:
            current_app.logger.exception("Bot Manager: dekripsi kredensial gagal")
            return jsonify({"ok": False, "error": "Kredensial tidak dapat dibuka. Hubungi administrator."}), 500
        except Exception:
            current_app.logger.exception("Bot Manager API error pada %s", request.path)
            return jsonify({"ok": False, "error": "Terjadi kesalahan internal. Silakan coba lagi."}), 500

    return wrapped


# ---------------------------------------------------------------------------
# Penyimpanan lokal per pengguna
# ---------------------------------------------------------------------------
def _cfg(name: str, default):
    return current_app.config.get(name, default)


def _storage_root() -> Path:
    raw = str(_cfg("BOT_STORAGE_ROOT", "") or "").strip()
    root = Path(raw) if raw else Path(__file__).resolve().parent.parent / "database" / "bot-projects"
    return root


def _user_root(user_id: int) -> Path:
    return _storage_root() / str(int(user_id))


def _project_storage_dir(user_id: int, project_id: int) -> Path:
    return _user_root(user_id) / "projects" / str(int(project_id))


def _project_root(user_id: int) -> Path:
    """Direktori project aktif pengguna.

    Project pertama (hasil seed dari konfigurasi lama) tetap memakai
    direktori legacy ``<user>/project`` sampai project kedua dibuat —
    saat itu direktorinya dipindahkan sekali ke ``projects/<id>``.
    Project-project berikutnya selalu di ``projects/<id>``.
    """
    legacy = _user_root(user_id) / "project"
    try:
        pid = _active_project_id(user_id)
    except Exception:
        return legacy
    if pid:
        candidate = _project_storage_dir(user_id, pid)
        if candidate.is_dir():
            return candidate
    return legacy


def _seed_default_project(user_id: int, config) -> int | None:
    """Buat baris project default dari bot_configs lama (sekali saja)."""
    try:
        now = db.iso()
        cursor = db.execute(
            "INSERT INTO bot_projects (user_id, name, runtime, node_version, python_version, entry_point, auto_start, version_source_node, version_source_python, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                user_id,
                config["project_name"] if "project_name" in config.keys() else None,
                config["runtime"],
                config["node_version"] if "node_version" in config.keys() else None,
                config["python_version"] if "python_version" in config.keys() else None,
                config["entry_point"],
                int(config["auto_start"] or 0),
                config["version_source_node"] if "version_source_node" in config.keys() else None,
                config["version_source_python"] if "version_source_python" in config.keys() else None,
                now,
                now,
            ),
        )
        project_id = int(cursor.lastrowid)
        db.execute(
            "UPDATE bot_configs SET project_id = ? WHERE user_id = ?",
            (project_id, user_id),
        )
        return project_id
    except Exception:
        return None


def _active_project_id(user_id: int) -> int | None:
    row = db.query_one("SELECT project_id FROM bot_configs WHERE user_id = ?", (user_id,))
    if row is None or "project_id" not in row.keys():
        return None
    if row["project_id"]:
        return int(row["project_id"])
    config = _ensure_bot_config(user_id)
    row = db.query_one("SELECT project_id FROM bot_configs WHERE user_id = ?", (user_id,))
    return int(row["project_id"]) if row is not None and "project_id" in row.keys() and row["project_id"] else None


def _create_new_project(
    user_id: int,
    *,
    name: str | None,
    runtime: str,
    node_version: int | None,
    python_version: str | None,
) -> int:
    """Buat project BARU: runtime pilihan wizard dikunci untuk project ini.

    Tidak menjalankan validasi kunci runtime project lama (pembuatan
    project bukan penggantian runtime). Direktori project lama yang
    aktif dipindahkan ke slot permanennya bila masih di legacy path.
    """
    config = _ensure_bot_config(user_id)
    # Project seed bawaan (runtime auto, tanpa nama) bukan project sungguhan:
    # pembuatan pertama memakainya kembali alih-alih menghabiskan slot.
    existing_rows = db.query_all(
        "SELECT * FROM bot_projects WHERE user_id = ? ORDER BY id ASC", (user_id,)
    )
    if len(existing_rows) == 1:
        only = existing_rows[0]
        if only["runtime"] == "auto" and not only["name"]:
            now_reuse = db.iso()
            db.execute(
                "UPDATE bot_projects SET name = ?, runtime = ?, node_version = ?, python_version = ?, "
                "entry_point = NULL, updated_at = ? WHERE id = ? AND user_id = ?",
                (name, runtime, node_version, python_version, now_reuse, int(only["id"]), user_id),
            )
            db.execute(
                "UPDATE bot_configs SET project_id = ?, runtime = ?, project_name = ?, node_version = ?, "
                "python_version = ?, entry_point = NULL, updated_at = ? WHERE user_id = ?",
                (int(only["id"]), runtime, name, node_version, python_version, now_reuse, user_id),
            )
            _project_root(user_id).mkdir(parents=True, exist_ok=True)
            db.add_activity(user_id, f"Project dibuat: {name or 'project'} ({runtime}).", "success", "bot")
            return int(only["id"])
    # Batas keras: maksimal 2 project per akun (divalidasi di sini, di
    # dalam lock operasi per user, bukan hanya di frontend).
    existing_count = len(existing_rows)
    if int(existing_count or 0) >= 2:
        raise rdp.ConfigError(
            "Batas project tercapai (2/2). Hapus project yang tidak digunakan untuk membuat project baru."
        )
    old_pid = _active_project_id(user_id)
    old_dir = _project_root(user_id)
    now = db.iso()
    cursor = db.execute(
        "INSERT INTO bot_projects (user_id, name, runtime, node_version, python_version, entry_point, auto_start, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, NULL, 0, ?, ?)",
        (user_id, name, runtime, node_version, python_version, now, now),
    )
    new_id = int(cursor.lastrowid)
    if old_pid and old_pid != new_id and old_dir.is_dir():
        target = _project_storage_dir(user_id, old_pid)
        if not target.exists() and old_dir.resolve() != target.resolve():
            target.parent.mkdir(parents=True, exist_ok=True)
            old_dir.rename(target)
    new_dir = _project_storage_dir(user_id, new_id)
    new_dir.mkdir(parents=True, exist_ok=True)
    db.execute(
        "UPDATE bot_configs SET project_id = ?, runtime = ?, project_name = ?, node_version = ?, "
        "python_version = ?, entry_point = NULL, updated_at = ? WHERE user_id = ?",
        (new_id, runtime, name, node_version, python_version, now, user_id),
    )
    db.add_activity(user_id, f"Project baru dibuat: {name or 'project'} ({runtime}).", "success", "bot")
    return new_id


def _quota_bytes() -> int:
    return int(_cfg("BOT_STORAGE_QUOTA_MB", 500) or 500) * 1024 * 1024


def _upload_limit() -> int:
    return int(_cfg("BOT_UPLOAD_MAX_BYTES", 50 * 1024 * 1024) or 50 * 1024 * 1024)


def _max_files() -> int:
    return int(_cfg("BOT_MAX_PROJECT_FILES", 2000) or 2000)


def normalize_logical_path(raw: Any) -> str:
    """Normalisasi path logis di dalam project; tolak traversal absolut."""
    text = str(raw or "").replace("\\", "/").strip()
    if _DRIVE_RE.search(text):
        raise rdp.ConfigError("Path tidak valid.")
    parts: list[str] = []
    for segment in text.split("/"):
        segment = segment.strip()
        if segment in ("", "."):
            continue
        if segment == "..":
            raise rdp.ConfigError("Path tidak valid: tidak boleh keluar dari folder project.")
        parts.append(segment)
    return "/".join(parts)


def _resolve(user_id: int, logical: str) -> Path:
    root = _project_root(user_id).resolve()
    target = (root / logical).resolve() if logical else root
    if target != root and root not in target.parents:
        raise rdp.ConfigError("Path tidak valid: di luar folder project.")
    return target


_FM_THREAD_LOCKS: dict[int, threading.Lock] = {}
_FM_THREAD_LOCKS_GUARD = threading.Lock()


@contextmanager
def _file_op_lock(user_id: int):
    """Satu operasi file pada satu waktu per workspace pengguna.

    Menggabungkan threading lock (Windows/pengujian) dengan flock antar
    proses bila tersedia (berbagai worker gunicorn di Linux), mencegah
    upload/extract/delete yang berjalan bersamaan saling menimpa.
    """
    with _FM_THREAD_LOCKS_GUARD:
        lock = _FM_THREAD_LOCKS.setdefault(int(user_id), threading.Lock())
    lock.acquire()
    handle = None
    flocked = False
    try:
        root = _user_root(user_id)
        root.mkdir(parents=True, exist_ok=True)
        handle = open(root / ".fm.lock", "a+")
        try:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            flocked = True
        except (ImportError, OSError, AttributeError):
            flocked = False
        yield
    finally:
        if handle is not None:
            try:
                if flocked:
                    import fcntl

                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            except Exception:
                pass
            handle.close()
        lock.release()


def _fm_locked(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        with _file_op_lock(int(g.user["id"])):
            return fn(*args, **kwargs)

    return wrapper


def _clear_project_contents(user_id: int) -> tuple[int, int, list[str]]:
    """Hapus SELURUH isi workspace project user ini (bukan root-nya).

    Mengembalikan (file_count, dir_count, errors). Hanya anak langsung
    dari root project yang disentuh; target di luar root ditolak.
    Kegagalan per item dicatat dan tidak menghentikan sisanya.
    """
    root = _project_root(user_id)
    files_deleted = 0
    dirs_deleted = 0
    errors: list[str] = []
    if not root.is_dir():
        return 0, 0, errors
    root_resolved = root.resolve()
    for child in sorted(root.iterdir(), key=lambda p: p.name.lower()):
        try:
            resolved = child.resolve()
            if resolved.parent != root_resolved:
                errors.append(f"{child.name}: di luar workspace, dilewati")
                continue
            if child.is_dir() and not child.is_symlink():
                count = sum(1 for p in child.rglob("*") if p.is_file())
                shutil.rmtree(child)
                files_deleted += count
                dirs_deleted += 1
            else:
                child.unlink()
                files_deleted += 1
        except OSError as exc:
            errors.append(f"{child.name}: {exc}")
    return files_deleted, dirs_deleted, errors


def _apply_staged_replace(user_id: int, staged: list[tuple[str, bytes]]) -> list[str]:
    """Tulis staged ke direktori staging, lalu ganti isi project sekaligus.

    Urutan aman: tulis+verifikasi semua file di staging dulu; hanya bila
    berhasil, bersihkan workspace lama dan pindahkan hasilnya. Bila
    pembersihan/pemindahan gagal di tengah, workspace TIDAK ditinggalkan
    setengah tertulis dari staging yang belum selesai (staging dibuang,
    project lama masih utuh selama fase tulis staging).
    """
    user_root = _user_root(user_id)
    stage_root = user_root / ".fm-stage"
    if stage_root.exists():
        shutil.rmtree(stage_root)
    stage_root.mkdir(parents=True, exist_ok=True)
    try:
        for logical, content in staged:
            dest = stage_root.joinpath(*logical.split("/"))
            if stage_root.resolve() not in dest.resolve().parents and dest.resolve() != stage_root.resolve():
                raise rdp.ConfigError(f"Path staging tidak aman: {logical}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_suffix(dest.suffix + ".tmp-stage")
            tmp.write_bytes(content)
            tmp.replace(dest)
    except Exception:
        shutil.rmtree(stage_root, ignore_errors=True)
        raise
    # Swap atomik via rename: project lama diparkir dulu, staging menjadi
    # project root. Bila rename staging gagal, project lama dikembalikan
    # utuh — workspace tidak pernah tertinggal setengah terhapus.
    project_root = _project_root(user_id)
    backup_root = user_root / ".fm-old"
    if backup_root.exists():
        shutil.rmtree(backup_root)
    had_old = project_root.exists()
    if had_old:
        project_root.rename(backup_root)
    project_root.mkdir(parents=True, exist_ok=True)
    try:
        # stage_root dan project_root satu filesystem (sama-sama di bawah
        # user root): pindahkan anak-anak staging ke root kosong hasil
        # rename; root staging dipertahankan sampai semua pindah.
        for child in sorted(stage_root.iterdir(), key=lambda p: p.name.lower()):
            shutil.move(str(child), str(project_root / child.name))
    except Exception:
        # Rollback: buang isi parsial, kembalikan project lama utuh.
        shutil.rmtree(project_root, ignore_errors=True)
        if had_old and backup_root.exists():
            backup_root.rename(project_root)
        shutil.rmtree(stage_root, ignore_errors=True)
        raise
    shutil.rmtree(stage_root, ignore_errors=True)
    if backup_root.exists():
        shutil.rmtree(backup_root, ignore_errors=True)
    # Reset metadata project lama: entry point terkonfigurasi yang file-nya
    # tidak ada di project baru dibersihkan agar Start berikutnya
    # mendeteksi entry point dari workspace terbaru, bukan menunjuk
    # file project sebelumnya yang sudah tidak ada.
    try:
        cfg_row = db.query_one("SELECT entry_point FROM bot_configs WHERE user_id = ?", (user_id,))
        if cfg_row is not None and cfg_row["entry_point"]:
            configured = str(cfg_row["entry_point"]).replace("\\", "/")
            if not (project_root / configured).is_file():
                db.execute(
                    "UPDATE bot_configs SET entry_point = NULL, updated_at = ? WHERE user_id = ?",
                    (db.iso(), user_id),
                )
                db.add_activity(
                    user_id,
                    f"Entry point lama '{configured}' tidak ada di project baru; direset untuk deteksi otomatis.",
                    "info",
                    "bot",
                )
    except Exception:
        pass
    return [logical for logical, _content in staged]


def _is_sensitive(name: str) -> bool:
    base = Path(name).name
    return any(p.search(base) for p in _SENSITIVE_PATTERNS)


def _warnings_for(names: list[str]) -> list[str]:
    return [n for n in names if _is_sensitive(n)]


def _warn_suffix(warnings: list[str]) -> str:
    if not warnings:
        return ""
    joined = ", ".join(warnings[:5])
    more = f" (+{len(warnings) - 5} lainnya)" if len(warnings) > 5 else ""
    return f" Peringatan: file sensitif terdeteksi ({joined}{more}) — tersimpan privat di server ini, tidak dikirim ke GitHub; jangan bagikan isinya."


def _iter_project_files(user_id: int) -> list[Path]:
    root = _project_root(user_id)
    if not root.is_dir():
        return []
    return sorted(p for p in root.rglob("*") if p.is_file())


def _current_size(user_id: int) -> tuple[int, int]:
    files = _iter_project_files(user_id)
    total = 0
    for f in files:
        try:
            total += f.stat().st_size
        except OSError:
            pass
    return len(files), total


def _maybe_migrate_legacy(user_id: int) -> None:
    """Salin project lama dari repo GitHub ke storage lokal (satu kali).

    Transisi dari arsitektur lama (File Manager berbasis GitHub API).
    Marker mencegah pengulangan; kegagalan migrasi tidak menghalangi
    pemakaian (project lokal tetap bisa dimulai dari kosong).
    """
    user_root = _user_root(user_id)
    marker = user_root / ".legacy-imported"
    if marker.exists():
        return
    try:
        config = rdp.get_config(user_id)
        if config is None:
            return
        client = rdp.client_for_user(user_id)
        full_name = f"{config['repo_owner']}/{config['repo_name']}"
        from . import rdp as _rdp  # alias jelas untuk helper existing

        blobs, _trunc = _rdp._persistent_entries(client, full_name)
        prefix = str(_cfg("PERSISTENT_DIR", "persistent-data") or "persistent-data").strip("/") + f"/{PROJECT_SUBDIR}/"
        legacy = [b for b in blobs if str(b.get("path", "")).startswith(prefix)]
        if legacy:
            count, total = _current_size(user_id)
            limit_files = _max_files()
            limit_bytes = _quota_bytes()
            for entry in legacy:
                repo_path = str(entry.get("path"))
                logical = repo_path[len(prefix) :]
                if count >= limit_files:
                    break
                try:
                    logical_clean = normalize_logical_path(logical)
                except rdp.ConfigError:
                    continue
                data = client.get_file_bytes(full_name, repo_path)
                if data is None or total + len(data) > limit_bytes:
                    continue
                dest = _resolve(user_id, logical_clean)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
                if _is_sensitive(logical_clean):
                    try:
                        dest.chmod(0o600)
                    except OSError:
                        pass
                count += 1
                total += len(data)
            db.add_activity(
                user_id,
                f"Project bot lama dimigrasi dari repository GitHub ke penyimpanan server ({count} file).",
                "info",
                "bot",
            )
    except Exception:
        current_app.logger.warning("Migrasi legacy project bot gagal user=%s", user_id)
    finally:
        try:
            user_root.mkdir(parents=True, exist_ok=True)
            marker.write_text("1", encoding="utf-8")
        except OSError:
            pass


def _ensure_local_project(user_id: int, migrate: bool = False) -> None:
    """Siapkan direktori project lokal.

    Migrasi legacy dari GitHub HANYA dari jalur browser (daftar file),
    tidak pernah dari jalur agent — unduhan GitHub yang lambat tidak
    boleh menahan manifest/transfer saat Deploy/Start.
    """
    _project_root(user_id).mkdir(parents=True, exist_ok=True)
    if migrate:
        _maybe_migrate_legacy(user_id)


def _children(user_id: int, logical: str) -> list[dict[str, Any]]:
    _ensure_local_project(user_id)
    root = _resolve(user_id, logical)
    if root.exists() and root.is_file():
        raise rdp.ConfigError("Path tersebut adalah file, bukan folder.")
    root.mkdir(parents=True, exist_ok=True)
    items: list[dict[str, Any]] = []
    for child in sorted(root.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        child_logical = f"{logical}/{child.name}" if logical else child.name
        if child.is_dir():
            items.append(
                {"name": child.name, "path": child_logical, "type": "dir", "size_bytes": None, "is_zip": False}
            )
        elif child.is_file():
            items.append(
                {
                    "name": child.name,
                    "path": child_logical,
                    "type": "file",
                    "size_bytes": child.stat().st_size,
                    "is_zip": child.name.lower().endswith(".zip"),
                }
            )
    return items


# ---------------------------------------------------------------------------
# Konfigurasi bot & status
# ---------------------------------------------------------------------------
_NODE_MARKERS = {"package.json", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"}
_PYTHON_MARKERS = {"requirements.txt", "pyproject.toml", "setup.py", "Pipfile", "environment.yml"}
_PROJECT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
PYTHON_VERSION_CHOICES = {"3.11", "3.12", "3.13", "3.14"}


def _detect_project_runtime(user_id: int) -> str | None:
    """Deteksi jenis project dari file nyata di storage lokal panel.

    Mengembalikan "node", "python", "both", atau None. Marker dicari
    sampai kedalaman 3 folder; keberadaan file .py juga dihitung sebagai
    penanda Python lemah.
    """
    try:
        root = _project_root(user_id)
        if not root.is_dir():
            return None
        # Cari marker sampai kedalaman 3 folder (struktur ZIP bertingkat),
        # melewati direktori regenerable/__pycache__.
        names: set[str] = set()
        has_py_file = False
        queue: list[tuple[Path, int]] = [(root, 0)]
        seen: set[Path] = set()
        while queue:
            current, depth = queue.pop(0)
            try:
                resolved = current.resolve()
            except OSError:
                resolved = current
            if resolved in seen:
                continue
            seen.add(resolved)
            names.update(p.name.lower() for p in current.iterdir() if p.is_file())
            if any(p.is_file() and p.name.lower().endswith(".py") for p in current.iterdir()):
                has_py_file = True
            if depth >= 3:
                continue
            for child in current.iterdir():
                if child.is_dir() and child.name not in {"node_modules", ".venv", "__pycache__"} and not child.name.startswith("."):
                    queue.append((child, depth + 1))
    except OSError:
        return None
    has_node = bool(names & _NODE_MARKERS)
    has_python = bool(names & _PYTHON_MARKERS) or has_py_file
    if has_node and has_python:
        return "both"
    if has_node:
        return "node"
    if has_python:
        return "python"
    return None


def _detect_runtime_from_paths(paths: list[str]) -> dict[str, Any]:
    """Skor runtime dari daftar path (isi ZIP / file terpilih wizard).

    Manifest dependency berbobot paling besar; file kode hanya penanda
    lemah yang dibatasi, sehingga satu file .js tambahan pada project
    Python (atau sebaliknya) tidak membalikkan pilihan. Seri/kosong →
    detected None (ambigu, user memilih manual).
    """
    skip_dirs = {"node_modules", ".venv", ".git", "__pycache__"}
    scores = {"node": 0, "python": 0}
    reasons: list[str] = []
    code_counts = {"node": 0, "python": 0}
    for raw in paths:
        parts = [seg for seg in str(raw or "").replace("\\", "/").split("/") if seg and seg != "."]
        if not parts or any(seg.lower() in skip_dirs for seg in parts):
            continue
        name = parts[-1].lower()
        if name == "package.json":
            scores["node"] += 3
            reasons.append("package.json")
        elif name in {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"}:
            scores["node"] += 2
            reasons.append(name)
        elif name in {"requirements.txt", "pyproject.toml", "setup.py", "setup.cfg", "pipfile"}:
            scores["python"] += 3
            reasons.append(name)
        elif name.endswith(".py"):
            code_counts["python"] += 1
        elif name.endswith((".js", ".mjs", ".cjs")):
            code_counts["node"] += 1
    # Kontribusi file kode dibatasi agar tidak mengalahkan manifest.
    scores["node"] += min(code_counts["node"], 2)
    scores["python"] += min(code_counts["python"], 2)
    if code_counts["node"] and "file .js" not in reasons:
        reasons.append("file .js/.mjs/.cjs")
    if code_counts["python"] and "file .py" not in reasons:
        reasons.append("file .py")
    detected = None
    if scores["node"] != scores["python"]:
        detected = "node" if scores["node"] > scores["python"] else "python"
    return {"detected": detected, "scores": scores, "reasons": reasons[:6]}


def _read_project_text(user_id: int, logical: str, limit: int = 262144) -> str | None:
    try:
        path = _resolve(user_id, logical)
        if not path.is_file() or path.stat().st_size > limit:
            return None
        return path.read_text(encoding="utf-8", errors="ignore")
    except (OSError, rdp.ConfigError):
        return None


def _node_major_from_spec(spec: str) -> int | None:
    text = str(spec or "")
    minimums = [int(n) for n in re.findall(r">=\s*v?(\d+)", text)]
    if minimums:
        return max(minimums)
    match = re.match(r"\s*[\^~v=]*\s*(\d+)", text)
    return int(match.group(1)) if match else None


def _detect_node_version(user_id: int) -> tuple[int | None, str]:
    """(versi, sumber) Node.js: .nvmrc/.node-version > engines.node > default LTS 22."""
    for name in (".nvmrc", ".node-version"):
        text = _read_project_text(user_id, name, limit=1024)
        if text:
            major = _node_major_from_spec(text.strip().splitlines()[0] if text.strip() else "")
            if major in {20, 21, 22, 23, 24, 25}:
                return major, f"file:{name}"
    pkg_text = _read_project_text(user_id, "package.json")
    if pkg_text:
        try:
            engines = (json.loads(pkg_text).get("engines") or {}).get("node")
        except ValueError:
            engines = None
        major = _node_major_from_spec(str(engines or ""))
        if major in {20, 21, 22, 23, 24, 25}:
            return major, "file:engines.node di package.json"
        # engines menuntut major di luar pilihan yang tersedia: jangan
        # menebak; default LTS tetap dipakai runner (auto).
    return 22, "default"


def _detect_python_version(user_id: int) -> tuple[str | None, str]:
    """(versi, sumber) Python: .python-version > Pipfile/pyproject > aiogram 2.x > default 3.12."""
    choices = ["3.11", "3.12", "3.13", "3.14"]
    version_text = _read_project_text(user_id, ".python-version", limit=1024)
    if version_text:
        match = re.match(r"\s*3\.(\d+)", version_text)
        if match and f"3.{match.group(1)}" in choices:
            return f"3.{match.group(1)}", "file:.python-version"
    pipfile = _read_project_text(user_id, "Pipfile")
    if pipfile:
        match = re.search(r'python_version\s*=\s*"3\.(\d+)"', pipfile)
        if match and f"3.{match.group(1)}" in choices:
            return f"3.{match.group(1)}", "file:Pipfile"
    pyproject_text = _read_project_text(user_id, "pyproject.toml")
    if pyproject_text:
        match = re.search(r"requires-python\s*=\s*\"[^\"]*?>=\s*3\.(\d+)", pyproject_text)
        if match:
            minimum_minor = int(match.group(1))
            for choice in choices:
                if int(choice.split(".")[1]) >= minimum_minor:
                    return choice, "file:requires-python di pyproject.toml"
    requirements_text = _read_project_text(user_id, "requirements.txt") or ""
    # aiogram 2.x butuh aiohttp 3.8 (wheel hanya sampai cp311): Python 3.11
    # adalah kombinasi kompatibel tanpa mengubah kode bot 2.x.
    if re.search(r"(?mi)^\s*aiogram\s*(==|~=)\s*2\.", requirements_text):
        return "3.11", "file:requirements.txt (aiogram 2.x)"
    return "3.12", "default"


def _apply_auto_runtime_version(user_id: int) -> str | None:
    """Simpan versi terdeteksi HANYA bila versi masih otomatis (NULL).

    Pilihan manual pengguna tidak pernah ditimpa deteksi upload.
    Mengembalikan label versi yang diterapkan (untuk pesan/activity).
    """
    config = _ensure_bot_config(user_id)
    runtime = config["runtime"]
    detected_type = _detect_project_runtime(user_id)
    applied: str | None = None
    if runtime == "node" or (runtime == "auto" and detected_type == "node"):
        if "node_version" in config.keys() and config["node_version"] is None:
            version, source = _detect_node_version(user_id)
            if version:
                db.execute(
                    "UPDATE bot_configs SET node_version = ?, version_source_node = ?, updated_at = ? WHERE user_id = ?",
                    (version, source, db.iso(), user_id),
                )
                active_pid = config["project_id"] if "project_id" in config.keys() else None
                if active_pid:
                    db.execute(
                        "UPDATE bot_projects SET node_version = ?, version_source_node = ?, updated_at = ? WHERE id = ? AND user_id = ?",
                        (version, source, db.iso(), active_pid, user_id),
                    )
                applied = f"Node.js {version}"
    if applied is None and (runtime == "python" or (runtime == "auto" and detected_type == "python")):
        if "python_version" in config.keys() and config["python_version"] is None:
            version, source = _detect_python_version(user_id)
            if version:
                db.execute(
                    "UPDATE bot_configs SET python_version = ?, version_source_python = ?, updated_at = ? WHERE user_id = ?",
                    (version, source, db.iso(), user_id),
                )
                active_pid = config["project_id"] if "project_id" in config.keys() else None
                if active_pid:
                    db.execute(
                        "UPDATE bot_projects SET python_version = ?, version_source_python = ?, updated_at = ? WHERE id = ? AND user_id = ?",
                        (version, source, db.iso(), active_pid, user_id),
                    )
                applied = f"Python {version}"
    if applied:
        db.add_activity(user_id, f"Versi runtime terdeteksi otomatis dari project: {applied}.", "info", "bot")
    return applied


def _ensure_bot_config(user_id: int):
    row = db.query_one("SELECT * FROM bot_configs WHERE user_id = ?", (user_id,))
    if row is None:
        now = db.iso()
        db.execute(
            "INSERT INTO bot_configs (user_id, created_at, updated_at) VALUES (?, ?, ?)",
            (user_id, now, now),
        )
        row = db.query_one("SELECT * FROM bot_configs WHERE user_id = ?", (user_id,))
    # Seed project default sekali dari konfigurasi lama (multi-project).
    if row is not None and "project_id" in row.keys() and not row["project_id"]:
        _seed_default_project(user_id, row)
        refreshed = db.query_one("SELECT * FROM bot_configs WHERE user_id = ?", (user_id,))
        if refreshed is not None:
            row = refreshed
    return row


def _active_session(user_id: int):
    row = rdp.latest_session_row(user_id)
    if row is not None and rdp._session_is_active(row):
        return row
    return None


def _agent_online(row, within_seconds: int = 45) -> bool:
    if row is None:
        return False
    seen = db.parse_iso(row["last_seen_at"])
    return bool(seen and (db.utcnow() - seen).total_seconds() <= within_seconds)


def _agent_state(agent) -> tuple[str, str]:
    if agent is None:
        return "not_installed", "Kocheng Runner belum terpasang"
    if _agent_online(agent):
        return "online", "Kocheng Runner online"
    if not agent["last_seen_at"]:
        return "not_connected", "Kocheng Runner belum terhubung"
    return "disconnected", "Kocheng Runner terputus"


def _rdp_state(latest, active_row) -> tuple[str, str, str]:
    """Status RDP sebagai dimensi TERPISAH dari Runner dan Bot.

    Mengembalikan (state, label, reason):
    - active: sesi berjalan (connection_ready membedakan siap vs provisioning)
    - expired: sesi terakhir sudah lewat expires_at
    - inactive: sesi terakhir selesai/dihentikan
    - none: belum pernah ada sesi
    """
    if active_row is not None:
        ready = bool(active_row["connection_ready"]) if "connection_ready" in active_row.keys() else False
        label = rdp._status_label(active_row, True)
        return ("active" if ready else "provisioning", label, "")
    if latest is None:
        return (
            "none",
            "Belum ada sesi RDP",
            "Belum ada sesi RDP. Jalankan RDP terlebih dahulu dari halaman Kontrol RDP.",
        )
    expires = db.parse_iso(latest["expires_at"]) if "expires_at" in latest.keys() else None
    if latest["status"] == "expired" or (expires and expires <= db.utcnow()):
        return (
            "expired",
            "Sesi kedaluwarsa",
            "Sesi RDP terakhir sudah kedaluwarsa. Jalankan sesi RDP baru dari halaman Kontrol RDP; "
            "Kocheng Runner hanya hidup selama sesi RDP berjalan.",
        )
    return (
        "inactive",
        rdp._status_label(latest, False),
        "Sesi RDP terakhir sudah berhenti. Jalankan RDP baru dari halaman Kontrol RDP untuk memakai Bot Manager.",
    )


# Perintah yang tidak selesai melewati TTL ini dianggap macet: pending yang
# tak pernah diambil Runner (session mati / agent tak pernah poll) dan
# delivered yang tak pernah dilaporkan hasilnya. Tanpa reaper ini satu
# command lama dari sesi sebelumnya membuat UI selamanya "PREPARING" dan
# semua tombol mati (kasus produksi nyata: command sesi lama pending abadi).
_COMMAND_PENDING_TTL_MINUTES = 45
_COMMAND_DELIVERED_TTL_MINUTES = 45


def _reap_stale_bot_commands(user_id: int, active_session_id: int | None) -> set[int]:
    """Batalkan command pending/delivered yang tak lagi mungkin selesai.

    Mengembalikan daftar command_id yang baru saja digagalkan. Dipanggil
    dari jalur baca status dan sebelum antrean command baru, sehingga
    tidak ada status abadi yang mengunci UI.
    """
    rows = db.query_all(
        "SELECT id, session_id, status, created_at, delivered_at FROM bot_commands "
        "WHERE user_id = ? AND status IN ('pending', 'delivered') ORDER BY id ASC",
        (user_id,),
    )
    if not rows:
        return set()
    now = db.utcnow()
    reaped: set[int] = set()
    for row in rows:
        reason = None
        if active_session_id is None or int(row["session_id"]) != int(active_session_id):
            reason = "Sesi RDP tempat perintah ini dikirim sudah tidak aktif; perintah dibatalkan."
        else:
            stamp = db.parse_iso(row["delivered_at"] if row["status"] == "delivered" else row["created_at"])
            ttl = _COMMAND_DELIVERED_TTL_MINUTES if row["status"] == "delivered" else _COMMAND_PENDING_TTL_MINUTES
            if stamp and (now - stamp).total_seconds() > ttl * 60:
                reason = (
                    f"Perintah tidak selesai dalam {ttl} menit "
                    f"({'tidak pernah diambil' if row['status'] == 'pending' else 'tidak pernah dilaporkan'} Kocheng Runner); "
                    "ditandai gagal agar tidak menggantung."
                )
        if reason:
            db.execute(
                "UPDATE bot_commands SET status = 'failed', error = ?, completed_at = ? WHERE id = ? AND status IN ('pending', 'delivered')",
                (reason, db.iso(), int(row["id"])),
            )
            reaped.add(int(row["id"]))
    if reaped:
        _mark_deps_interrupted(user_id, "Sesi RDP berakhir atau perintah bot macet saat instalasi dependency masih berjalan.")
        # Status bot transien tanpa command aktif di sesi berjalan tidak
        # punya pemilik; jangan biarkan 'starting' abadi. Bila sesi mati,
        # proses bot ikut mati bersama VM sesi.
        config = _ensure_bot_config(user_id)
        if config["bot_status"] in {"starting", "restarting", "stopping"}:
            remaining = db.query_one(
                "SELECT id FROM bot_commands WHERE user_id = ? AND status IN ('pending', 'delivered') LIMIT 1",
                (user_id,),
            )
            if remaining is None:
                if active_session_id is None:
                    db.execute(
                        "UPDATE bot_configs SET bot_status = 'offline', bot_pid = NULL, bot_started_at = NULL, "
                        "bot_error = 'Sesi RDP berakhir saat perintah bot diproses; bot tidak lagi berjalan.', updated_at = ? WHERE user_id = ?",
                        (db.iso(), user_id),
                    )
                else:
                    db.execute(
                        "UPDATE bot_configs SET bot_status = 'error', bot_error = 'Perintah bot terakhir gagal/macet di Kocheng Runner. Lihat Console.', updated_at = ? WHERE user_id = ?",
                        (db.iso(), user_id),
                    )
    return reaped


def _bot_controls(
    *, session, agent, bot_status: str, preparing: bool, preparing_type: str | None, rdp_reason: str
) -> dict[str, Any]:
    """Ketersediaan Start/Stop/Restart dihitung backend (bukan tebakan UI).

    Setiap tombol membawa alasan eksplisit bila nonaktif, dengan prioritas:
    perintah sedang diproses > RDP tidak aktif > Runner belum online >
    status bot saat ini.
    """
    base_reason = ""
    if preparing:
        base_reason = (
            f"Perintah {preparing_type or 'bot'} sedang diproses Kocheng Runner. Tunggu selesai atau lihat Console."
        )
    elif session is None:
        base_reason = rdp_reason or "RDP belum aktif."
    elif agent is None:
        base_reason = (
            "Kocheng Runner belum terpasang pada sesi RDP aktif ini. Tunggu agent online lalu muat ulang halaman."
        )
    elif not _agent_online(agent, within_seconds=90):
        base_reason = f"{_agent_state(agent)[1]} (heartbeat terakhir {agent['last_seen_at'] or 'belum pernah'}). Bot Manager bisa dipakai setelah Runner terhubung lagi pada sesi ini."

    def control(enabled: bool, state_reason: str) -> dict[str, Any]:
        return {"enabled": bool(enabled), "reason": "" if enabled else (base_reason or state_reason)}

    running_like_statuses = {"running", "starting", "restarting", "stopping"}
    return {
        "preparing": bool(preparing),
        "active_command_type": preparing_type,
        "start": control(
            not base_reason and bot_status not in running_like_statuses,
            "Bot sudah berjalan atau sedang dipersiapkan; Start tidak perlu diulang.",
        ),
        "restart": control(
            not base_reason and bot_status in {"running", "crashed", "error"},
            "Restart tersedia setelah bot pernah berjalan (status saat ini: %s)." % bot_status,
        ),
        "stop": control(
            not base_reason and bot_status in {"running", "starting"},
            "Bot tidak sedang berjalan; tidak ada yang perlu dihentikan.",
        ),
    }


def _status_payload(user) -> dict[str, Any]:
    user_id = int(user["id"])
    session = _active_session(user_id)
    _reap_stale_bot_commands(user_id, int(session["id"]) if session else None)
    config = _ensure_bot_config(user_id)
    latest = rdp.latest_session_row(user_id)
    # Runner diikat ke sesi RDP tempat ia berjalan. Bila sesi aktif tidak
    # ada, kartu Runner tetap menampilkan token sesi TERAKHIR (status
    # disconnected/revoked yang jujur) — bukan "belum terpasang" semu —
    # dengan penanda session_active agar UI bisa menjelaskannya.
    agent_session = session if session is not None else latest
    agent = agent_tokens.token_for_session(int(agent_session["id"])) if agent_session else None
    agent_state, agent_state_label = _agent_state(agent)
    rdp_state, rdp_state_label, rdp_reason = _rdp_state(latest, session)
    started_dt = db.parse_iso(config["bot_started_at"])
    uptime = None
    if config["bot_status"] == "running" and started_dt:
        uptime = max(0, int((db.utcnow() - started_dt).total_seconds()))
    _ensure_local_project(user_id)
    _detected_runtime = _detect_project_runtime(user_id)
    file_count, total_bytes = _current_size(user_id)
    commands = db.query_all(
        "SELECT id, session_id, type, status, error, created_at, completed_at FROM bot_commands WHERE user_id = ? ORDER BY id DESC LIMIT 10",
        (user_id,),
    )
    # "Preparing" hanya dari command sesi yang sedang aktif — command sesi
    # lama tidak boleh mengunci tombol selamanya (lihat reaper di atas).
    active_command = None
    if session is not None:
        for command in commands:
            if int(command["session_id"]) == int(session["id"]) and command["status"] in {"pending", "delivered"}:
                active_command = command
                break
    controls = _bot_controls(
        session=session,
        agent=agent
        if (session is not None and agent is not None and int(agent["session_id"]) == int(session["id"]))
        else None,
        bot_status=config["bot_status"],
        preparing=active_command is not None,
        preparing_type=str(active_command["type"]) if active_command else None,
        rdp_reason=rdp_reason,
    )
    persistent = rdp.persistent_payload(user_id)
    # Indikator deteksi versi: diturunkan dari kolom sumber versi yang
    # benar-benar ditulis proses deteksi/manual (bukan tebakan UI).
    _det_kind = config["runtime"] if config["runtime"] in {"node", "python"} else _detected_runtime
    _det_version = None
    _det_source = None
    if _det_kind == "node":
        _det_version = config["node_version"] if "node_version" in config.keys() else None
        _det_source = config["version_source_node"] if "version_source_node" in config.keys() else None
    elif _det_kind == "python":
        _det_version = config["python_version"] if "python_version" in config.keys() else None
        _det_source = config["version_source_python"] if "version_source_python" in config.keys() else None
    _kind_label = "Node.js" if _det_kind == "node" else "Python" if _det_kind == "python" else None
    if _det_kind in {"node", "python"} and _det_version and _det_source == "manual":
        _det_text = f"Versi dipilih secara manual ({_kind_label} {_det_version})."
        _det_state = "manual"
    elif _det_kind in {"node", "python"} and _det_version and str(_det_source or "").startswith("file:"):
        _det_text = f"✓ {_kind_label} {_det_version} terdeteksi dari {str(_det_source)[5:]}."
        _det_state = "detected"
    elif _det_kind in {"node", "python"} and _det_version:
        _det_text = f"Versi belum terdeteksi. Sistem menggunakan versi default yang didukung ({_kind_label} {_det_version})."
        _det_state = "default"
    elif _det_kind in {"node", "python"}:
        _det_text = "Menunggu file project untuk mendeteksi versi runtime."
        _det_state = "waiting"
    else:
        _det_text = "Menunggu file project untuk mendeteksi versi runtime."
        _det_state = "waiting"
    runtime_detection = {"state": _det_state, "text": _det_text, "kind": _det_kind, "version": _det_version}
    return {
        "ok": True,
        "configured": rdp.get_config(user_id) is not None,
        "runtime": config["runtime"],
        "entry_point": config["entry_point"],
        "auto_start": bool(config["auto_start"]),
        "project_name": config["project_name"] if "project_name" in config.keys() else None,
        "python_version": config["python_version"] if "python_version" in config.keys() else None,
        "detected_runtime": _detected_runtime,
        "runtime_detection": runtime_detection,
        "runtime_mismatch": bool(
            _detected_runtime in {"node", "python"}
            and config["runtime"] in {"node", "python"}
            and config["runtime"] != _detected_runtime
            and not ("runtime_ack" in config.keys() and config["runtime_ack"])
        ),
        "bot": {
            "status": config["bot_status"],
            "pid": config["bot_pid"],
            "started_at": config["bot_started_at"],
            "uptime_seconds": uptime,
            "exit_code": config["bot_exit_code"],
            "error": config["bot_error"],
            "cpu_percent": config["bot_cpu_percent"],
            "mem_mb": config["bot_mem_mb"],
            "mem_percent": config["bot_mem_percent"] if "bot_mem_percent" in config.keys() else None,
            "node_version": config["node_version"] if "node_version" in config.keys() else None,
            "project_id": config["project_id"] if "project_id" in config.keys() else None,
        },
        "agent": {
            "online": _agent_online(agent),
            "state": agent_state,
            "state_label": agent_state_label,
            "last_seen_at": agent["last_seen_at"] if agent else None,
            "hostname": agent["hostname"] if agent else None,
            "version": agent["agent_version"] if agent else None,
            "session_id": int(agent["session_id"]) if agent else None,
            "session_active": bool(
                session is not None and agent is not None and int(agent["session_id"]) == int(session["id"])
            ),
            "token_status": agent["status"] if agent else None,
            "instance_id": (
                agent["instance_id"][:12] if agent and "instance_id" in agent.keys() and agent["instance_id"] else None
            ),
        },
        "rdp": {
            "state": rdp_state,
            "state_label": rdp_state_label,
            "reason": rdp_reason,
            "active": bool(session),
            "id": int(session["id"]) if session else (int(latest["id"]) if latest else None),
            "expires_at": latest["expires_at"] if latest else None,
            "connection_ready": bool(session["connection_ready"]) if session else False,
        },
        "controls": controls,
        "session": {
            "active": bool(session),
            "id": int(session["id"]) if session else None,
            "state": rdp_state,
            "state_label": rdp_state_label,
            "reason": rdp_reason,
            "expires_at": latest["expires_at"] if latest else None,
            "connection_ready": bool(session["connection_ready"]) if session else False,
            "connection_mode": rdp.gateway.normalize_mode(rdp._col(latest, "connection_mode", "tailscale"), "tailscale")
            if latest
            else None,
            "status_label": rdp._status_label(session, True) if session else rdp_state_label,
        },
        "persistent_enabled": bool(persistent["enabled"]),
        "project": {"file_count": file_count, "total_bytes": total_bytes},
        "commands": [dict(c) for c in commands],
        "deps": _deps_payload(user_id, config, session=session, agent=agent, active_command=active_command),
    }


@bp.get("/bot")
@security.login_required
def bot_page():
    from flask import redirect, url_for

    return redirect(url_for("bot.bot_console_page"))


@bp.get("/bot/console")
@security.login_required
def bot_console_page():
    return render_template("bot.html", status=_status_payload(g.user), active_page="bot-console")


@bp.get("/bot/files")
@security.login_required
def bot_files_page():
    return render_template("bot_files.html", status=_status_payload(g.user), active_page="bot-files")


@bp.get("/bot/config")
@security.login_required
def bot_config_page():
    return render_template("bot_config.html", status=_status_payload(g.user), active_page="bot-config")


@bp.get("/bot/setup")
@security.login_required
def bot_setup_page():
    return render_template("bot_setup.html", status=_status_payload(g.user), active_page="bot-setup")


@bp.get("/bot/activity")
@security.login_required
def bot_activity_page():
    user_id = int(g.user["id"])
    try:
        rows = db.query_all(
            "SELECT level, source, message, created_at FROM activity_logs WHERE user_id = ? "
            "ORDER BY id DESC LIMIT 150",
            (user_id,),
        )
        activities = [dict(r) for r in rows]
    except Exception:
        activities = []
    commands = db.query_all(
        "SELECT id, type, status, error, created_at, completed_at FROM bot_commands "
        "WHERE user_id = ? ORDER BY id DESC LIMIT 50",
        (user_id,),
    )
    return render_template(
        "bot_activity.html",
        status=_status_payload(g.user),
        activities=activities,
        commands=[dict(c) for c in commands],
        active_page="bot-activity",
    )


@bp.get("/api/bot/status")
@security.login_required
@limiter.limit("60 per minute")
@api_errors
def api_bot_status():
    return jsonify(_status_payload(g.user))


@bp.post("/api/bot/config")
@security.login_required
@limiter.limit("20 per minute")
@api_errors
def api_bot_config():
    data = request.get_json(silent=True) or {}
    user_id = int(g.user["id"])
    _ensure_bot_config(user_id)
    current = db.query_one("SELECT * FROM bot_configs WHERE user_id = ?", (user_id,))
    runtime = str(data.get("runtime") or current["runtime"]).strip().lower()
    if runtime not in {"auto", "node", "python"}:
        raise rdp.ConfigError("Runtime tidak valid. Pilihan: auto, node, atau python.")
    create_project = data.get("create_project") in (True, 1, "1", "true", "on")
    if create_project and runtime not in {"node", "python"}:
        raise rdp.ConfigError("Pembuatan project membutuhkan pilihan runtime eksplisit (Node.js atau Python).")
    # Runtime TERKUNCI setelah project dibuat: begitu runtime eksplisit
    # (node/python) tersimpan, tidak ada jalur API yang dapat menggantinya
    # — kecuali pembuatan project BARU (create_project), yang runtime-nya
    # dikunci untuk project barunya sendiri dan tidak menyentuh project lama.
    # Project lama dengan runtime 'auto' masih boleh memilih pertama kali.
    if not create_project and current["runtime"] in {"node", "python"} and runtime != current["runtime"]:
        raise rdp.ConfigError(
            f"Runtime project sudah terkunci sebagai {current['runtime']} sejak project dibuat. "
            "Buat project baru untuk menggunakan runtime yang berbeda."
        )
    entry = current["entry_point"]
    if "entry_point" in data:
        raw_entry = str(data.get("entry_point") or "").strip().replace("\\", "/")
        if raw_entry.startswith("-") or _DRIVE_RE.search(raw_entry) or raw_entry.startswith("/"):
            raise rdp.ConfigError("Entry point harus path relatif di dalam project (mis. main.py atau bot/index.js).")
        if ".." in raw_entry.split("/"):
            raise rdp.ConfigError("Entry point tidak boleh keluar dari folder project.")
        entry = raw_entry[:200] or None
    auto_start = bool(current["auto_start"])
    if "auto_start" in data:
        raw = data.get("auto_start")
        auto_start = raw if isinstance(raw, bool) else str(raw).strip().lower() in {"1", "true", "on", "yes"}
    project_name = current["project_name"] if "project_name" in current.keys() else None
    if "project_name" in data:
        raw_name = str(data.get("project_name") or "").strip()
        if raw_name:
            if not _PROJECT_NAME_RE.match(raw_name) or ".." in raw_name or raw_name in {".", ".."}:
                raise rdp.ConfigError(
                    "Nama project tidak valid. Gunakan huruf/angka, spasi tidak diperbolehkan, "
                    "maksimal 64 karakter (mis. Kocheng)."
                )
            project_name = raw_name
    python_version = current["python_version"] if "python_version" in current.keys() else None
    if "python_version" in data:
        raw_py = str(data.get("python_version") or "").strip()
        if raw_py in ("", "auto"):
            python_version = None
        elif raw_py in PYTHON_VERSION_CHOICES:
            python_version = raw_py
        else:
            raise rdp.ConfigError("Versi Python tidak valid. Pilihan: Otomatis, 3.11, 3.12, 3.13, 3.14.")
    runtime_changed = runtime != current["runtime"]
    if runtime_changed and "runtime_ack" not in data:
        # Pergantian runtime eksplisit baru dari wizard/banner mismatch:
        # reset pengakuan mismatch lama agar deteksi dievaluasi ulang.
        pass
    if "runtime_ack" in data and data.get("runtime_ack"):
        db.execute("UPDATE bot_configs SET runtime_ack = 1 WHERE user_id = ?", (user_id,))
    node_version = current["node_version"] if "node_version" in current.keys() else None
    node_version_changed = False
    if "node_version" in data:
        raw_version = data.get("node_version")
        if raw_version in (None, "", "auto"):
            new_version = None
        else:
            try:
                new_version = int(raw_version)
            except (TypeError, ValueError):
                raise rdp.ConfigError("Versi Node.js tidak valid. Pilihan: Otomatis, 20, 21, 22, 23, 24, 25.")
            if new_version not in {20, 21, 22, 23, 24, 25}:
                raise rdp.ConfigError("Versi Node.js tidak valid. Pilihan: Otomatis, 20, 21, 22, 23, 24, 25.")
        node_version_changed = new_version != node_version
        node_version = new_version
    # Memilih "Otomatis" menjalankan deteksi ulang dari project terbaru
    # saat ini juga (bukan dibiarkan kosong tanpa hasil).
    redetected_notes: list[str] = []
    version_source_node = "manual" if node_version is not None else None
    version_source_python = "manual" if python_version is not None else None
    if "node_version" in data and node_version is None:
        detected_node, source_node = _detect_node_version(user_id)
        if detected_node:
            node_version = detected_node
            version_source_node = source_node
            redetected_notes.append(f"Node.js {detected_node}")
    if "python_version" in data and python_version is None:
        detected_py, source_py = _detect_python_version(user_id)
        if detected_py:
            python_version = detected_py
            version_source_python = source_py
            redetected_notes.append(f"Python {detected_py}")
    # Versi runtime yang tidak relevan dengan jenis runtime project tidak
    # pernah disimpan (project Python tidak membawa versi Node, dst).
    if runtime == "python":
        node_version = None
        version_source_node = None
    elif runtime == "node":
        python_version = None
        version_source_python = None
    python_version_changed = "python_version" in data and python_version != (
        current["python_version"] if "python_version" in current.keys() else None
    )
    db.execute(
        "UPDATE bot_configs SET runtime = ?, entry_point = ?, auto_start = ?, node_version = ?, "
        "project_name = ?, python_version = ?, version_source_node = ?, version_source_python = ?, "
        "updated_at = ? WHERE user_id = ?",
        (
            runtime, entry, 1 if auto_start else 0, node_version, project_name, python_version,
            version_source_node, version_source_python, db.iso(), user_id,
        ),
    )
    if create_project:
        with _file_op_lock(user_id):
            _create_new_project(
                user_id,
                name=project_name,
                runtime=runtime,
                node_version=node_version,
                python_version=python_version,
            )
        security.audit("bot_project_created", f"runtime={runtime} name={project_name or '-'}")
        return jsonify(
            {
                "ok": True,
                "message": f"Project baru dibuat ({runtime}). Unggah file project lewat File Manager.",
                **_status_payload(g.user),
            }
        )
    # Cerminkan perubahan ke baris project aktif (sumber runtime per project).
    active_pid = current["project_id"] if "project_id" in current.keys() else None
    if active_pid:
        try:
            db.execute(
                "UPDATE bot_projects SET runtime = ?, node_version = ?, python_version = ?, name = ?, "
                "version_source_node = ?, version_source_python = ?, "
                "entry_point = ?, auto_start = ?, updated_at = ? WHERE id = ? AND user_id = ?",
                (
                    runtime, node_version, python_version, project_name,
                    version_source_node, version_source_python,
                    entry, 1 if auto_start else 0, db.iso(), active_pid, user_id,
                ),
            )
        except Exception:
            pass
    security.audit(
        "bot_config_saved",
        f"runtime={runtime} entry={entry or '-'} auto_start={auto_start} node_version={node_version or 'auto'} "
        f"python_version={python_version or 'auto'} project={project_name or '-'}",
    )
    message = "Konfigurasi bot disimpan."
    if redetected_notes:
        message += f" Versi terdeteksi otomatis: {', '.join(redetected_notes)}."
    if node_version_changed or runtime_changed or python_version_changed:
        # Ganti versi Node: hentikan bot secara aman lewat antrean command
        # biasa. Dependency tidak dihapus di sini; Runner akan memasang
        # ulang hanya bila fingerprint (termasuk versi Node aktif) berubah
        # pada Start berikutnya.
        session = _active_session(user_id)
        stopped = False
        if session is not None:
            agent = agent_tokens.token_for_session(int(session["id"]))
            if agent is not None and agent["status"] == "active" and _agent_online(agent, within_seconds=90):
                if current["bot_status"] in {"running", "starting"}:
                    db.execute(
                        "INSERT INTO bot_commands (user_id, session_id, type, status, created_at) "
                        "VALUES (?, ?, 'stop', 'pending', ?)",
                        (user_id, int(session["id"]), db.iso()),
                    )
                    db.execute(
                        "UPDATE bot_configs SET bot_status = 'stopping', updated_at = ? WHERE user_id = ?",
                        (db.iso(), user_id),
                    )
                    stopped = True
        change_note = (
            f"Runtime diubah ke {runtime}." if runtime_changed
            else f"Versi Node.js diubah ke {node_version or 'otomatis'}."
        )
        if stopped:
            message = (
                f"{change_note} Bot sedang dihentikan dengan aman; "
                "tekan Start Bot untuk memasang/menjalankan dengan pengaturan baru."
            )
        else:
            message = f"{change_note} Berlaku pada Start berikutnya."
    return jsonify({"ok": True, "message": message, **_status_payload(g.user)})


@bp.get("/api/bot/projects")
@security.login_required
@limiter.limit("60 per minute")
@api_errors
def api_bot_projects_list():
    user_id = int(g.user["id"])
    config = _ensure_bot_config(user_id)
    active_id = config["project_id"] if "project_id" in config.keys() else None
    try:
        rows = db.query_all(
            "SELECT id, name, runtime, node_version, python_version, entry_point, auto_start, created_at, "
            "version_source_node, version_source_python "
            "FROM bot_projects WHERE user_id = ? ORDER BY id ASC",
            (user_id,),
        )
        projects = [dict(r) for r in rows]
    except Exception:
        projects = []
    for project in projects:
        project["active"] = int(project["id"]) == int(active_id or 0)
    return jsonify({"ok": True, "projects": projects, "active_project_id": active_id})


@bp.post("/api/bot/projects/switch")
@security.login_required
@limiter.limit("20 per minute")
@api_errors
def api_bot_project_switch():
    user_id = int(g.user["id"])
    data = request.get_json(silent=True) or {}
    try:
        target_id = int(data.get("project_id") or 0)
    except (TypeError, ValueError):
        raise rdp.ConfigError("Project tidak valid.")
    row = db.query_one(
        "SELECT * FROM bot_projects WHERE id = ? AND user_id = ?",
        (target_id, user_id),
    )
    if row is None:
        raise rdp.ConfigError("Project tidak ditemukan untuk akun ini.")
    config = _ensure_bot_config(user_id)
    if int(config["project_id"] or 0) == target_id if "project_id" in config.keys() else False:
        return jsonify({"ok": True, "message": "Project sudah aktif.", **_status_payload(g.user)})
    # Satu bot aktif per akun: ganti project hanya boleh setelah bot
    # benar-benar berhenti (bukan sekadar antrian stop).
    if config["bot_status"] in {"starting", "running", "stopping", "restarting"}:
        active_name = config["project_name"] if "project_name" in config.keys() else None
        raise rdp.ConfigError(
            f"Project {active_name or 'aktif'} sedang berjalan. "
            "Hentikan project tersebut sebelum menjalankan project lain."
        )
    db.execute(
        "UPDATE bot_configs SET project_id = ?, runtime = ?, project_name = ?, node_version = ?, "
        "python_version = ?, version_source_node = ?, version_source_python = ?, "
        "entry_point = ?, auto_start = ?, updated_at = ? WHERE user_id = ?",
        (
            target_id,
            row["runtime"],
            row["name"],
            row["node_version"],
            row["python_version"],
            row["version_source_node"] if "version_source_node" in row.keys() else None,
            row["version_source_python"] if "version_source_python" in row.keys() else None,
            row["entry_point"],
            int(row["auto_start"] or 0),
            db.iso(),
            user_id,
        ),
    )
    _project_root(user_id).mkdir(parents=True, exist_ok=True)
    db.add_activity(user_id, f"Project aktif diganti ke '{row['name'] or target_id}' ({row['runtime']}).", "info", "bot")
    security.audit("bot_project_switched", f"project={target_id}")
    return jsonify({"ok": True, "message": "Project aktif diganti.", **_status_payload(g.user)})


@bp.post("/api/bot/projects/delete")
@security.login_required
@limiter.limit("20 per minute")
@api_errors
def api_bot_project_delete():
    user_id = int(g.user["id"])
    data = request.get_json(silent=True) or {}
    try:
        target_id = int(data.get("project_id") or 0)
    except (TypeError, ValueError):
        raise rdp.ConfigError("Project tidak valid.")
    with _file_op_lock(user_id):
        row = db.query_one(
            "SELECT * FROM bot_projects WHERE id = ? AND user_id = ?",
            (target_id, user_id),
        )
        if row is None:
            raise rdp.ConfigError("Project tidak ditemukan untuk akun ini.")
        config = _ensure_bot_config(user_id)
        is_active = "project_id" in config.keys() and int(config["project_id"] or 0) == target_id
        if is_active and config["bot_status"] in {"starting", "running", "stopping", "restarting"}:
            raise rdp.ConfigError(
                "Project yang sedang berjalan tidak dapat dihapus. Hentikan bot terlebih dahulu."
            )
        target_dir = _project_storage_dir(user_id, target_id)
        legacy_dir = _user_root(user_id) / "project"
        delete_dir = target_dir if target_dir.is_dir() else (legacy_dir if is_active else target_dir)
        errors: list[str] = []
        if delete_dir.is_dir():
            try:
                shutil.rmtree(delete_dir)
            except OSError as exc:
                errors.append(str(exc))
        if errors:
            # Jangan klaim terhapus bila direktori masih ada.
            raise rdp.ConfigError(
                "Sebagian file project gagal dihapus: " + "; ".join(errors[:3])
                + ". Project tidak dihapus; periksa kembali lalu coba lagi."
            )
        db.execute("DELETE FROM bot_projects WHERE id = ? AND user_id = ?", (target_id, user_id))
        if is_active:
            remaining = db.query_one(
                "SELECT * FROM bot_projects WHERE user_id = ? ORDER BY id ASC LIMIT 1",
                (user_id,),
            )
            if remaining is not None:
                db.execute(
                    "UPDATE bot_configs SET project_id = ?, runtime = ?, project_name = ?, node_version = ?, "
                    "python_version = ?, version_source_node = ?, version_source_python = ?, entry_point = ?, "
                    "auto_start = ?, bot_status = 'offline', bot_pid = NULL, updated_at = ? WHERE user_id = ?",
                    (
                        int(remaining["id"]), remaining["runtime"], remaining["name"],
                        remaining["node_version"], remaining["python_version"],
                        remaining["version_source_node"] if "version_source_node" in remaining.keys() else None,
                        remaining["version_source_python"] if "version_source_python" in remaining.keys() else None,
                        remaining["entry_point"], int(remaining["auto_start"] or 0),
                        db.iso(), user_id,
                    ),
                )
                _project_root(user_id).mkdir(parents=True, exist_ok=True)
            else:
                db.execute(
                    "UPDATE bot_configs SET project_id = NULL, runtime = 'auto', project_name = NULL, "
                    "node_version = NULL, python_version = NULL, version_source_node = NULL, "
                    "version_source_python = NULL, entry_point = NULL, auto_start = 0, "
                    "bot_status = 'offline', bot_pid = NULL, updated_at = ? WHERE user_id = ?",
                    (db.iso(), user_id),
                )
        db.add_activity(user_id, f"Project '{row['name'] or target_id}' dihapus.", "warning", "bot")
        security.audit("bot_project_deleted", f"project={target_id}")
    return jsonify({"ok": True, "message": "Project dihapus.", **_status_payload(g.user)})


@bp.post("/api/bot/detect-runtime")
@security.login_required
@limiter.limit("20 per minute")
@api_errors
def api_bot_detect_runtime():
    """Deteksi runtime dari file/ZIP yang dipilih pada wizard project baru.

    ZIP hanya dibaca daftar isinya di memori (tidak diekstrak/ditulis);
    pemilihan manual pengguna sesudah ini tetap keputusan akhir.
    """
    paths: list[str] = []
    data = request.get_json(silent=True) or {}
    for raw in data.get("paths") or []:
        if isinstance(raw, str) and raw.strip():
            paths.append(raw.strip()[:500])
    form_paths = request.form.get("paths") or ""
    if form_paths:
        try:
            parsed_paths = json.loads(form_paths)
            if isinstance(parsed_paths, list):
                paths += [str(p)[:500] for p in parsed_paths if isinstance(p, str) and p.strip()]
        except (ValueError, TypeError):
            pass
    for storage in request.files.getlist("files") or request.files.getlist("file"):
        filename = (storage.filename or "").strip()
        if not filename:
            continue
        if filename.lower().endswith(".zip"):
            try:
                with zipfile.ZipFile(io.BytesIO(storage.read())) as archive:
                    paths += [info.filename for info in archive.infolist()[:2000] if not info.is_dir()]
            except (zipfile.BadZipFile, OSError):
                raise rdp.ConfigError(f"Arsip {filename} bukan ZIP yang valid.")
        else:
            paths.append(filename)
    if len(paths) > 5000:
        paths = paths[:5000]
    result = _detect_runtime_from_paths(paths)
    return jsonify({"ok": True, **result})


@bp.post("/api/bot/command")
@security.login_required
@limiter.limit("20 per minute")
@api_errors
def api_bot_command():
    data = request.get_json(silent=True) or {}
    ctype = str(data.get("type") or "").strip().lower()
    if ctype not in COMMAND_TYPES:
        raise rdp.ConfigError("Perintah bot tidak valid.")
    user_id = int(g.user["id"])
    session = _active_session(user_id)
    _reap_stale_bot_commands(user_id, int(session["id"]) if session else None)
    if session is None:
        _state, _label, reason = _rdp_state(rdp.latest_session_row(user_id), None)
        raise rdp.ConfigError(f"RDP belum aktif. {reason}")
    agent = agent_tokens.token_for_session(int(session["id"]))
    if agent is None or agent["status"] != "active":
        raise rdp.ConfigError("Kocheng Runner belum terpasang pada sesi ini. Tunggu agent online lalu coba lagi.")
    if not _agent_online(agent, within_seconds=90):
        state_label = _agent_state(agent)[1]
        raise rdp.ConfigError(f"{state_label}. Deploy/Start tersedia setelah agent terhubung pada sesi ini.")
    existing = db.query_one(
        "SELECT * FROM bot_commands WHERE session_id = ? AND type = ? AND status IN ('pending', 'delivered') ORDER BY id DESC LIMIT 1",
        (int(session["id"]), ctype),
    )
    if existing is not None:
        return jsonify(
            {
                "ok": True,
                "command_id": int(existing["id"]),
                "command": dict(existing),
                "message": f"Perintah {ctype} sudah dalam antrean.",
            }
        )
    # Start/Restart adalah satu keluarga persiapan: jangan antrekan
    # keduanya bersamaan (agent menjalankannya sekuensial dan akan
    # mengeksekusi proses ganda yang tidak diinginkan).
    if ctype in {"start", "restart"}:
        sibling = db.query_one(
            "SELECT * FROM bot_commands WHERE session_id = ? AND type IN ('start', 'restart') "
            "AND status IN ('pending', 'delivered') ORDER BY id DESC LIMIT 1",
            (int(session["id"]),),
        )
        if sibling is not None:
            return jsonify(
                {
                    "ok": True,
                    "command_id": int(sibling["id"]),
                    "command": dict(sibling),
                    "message": f"Perintah {sibling['type']} sedang diproses; permintaan {ctype} tidak dibuat duplikat.",
                }
            )
    # Guard status bot nyata (setelah dedup antrean di atas): cegah Start
    # ganda saat bot sudah hidup dan Restart/Stop tanpa proses.
    _config_now = _ensure_bot_config(user_id)
    _bot_now = _config_now["bot_status"]
    if ctype == "start" and _bot_now in {"running", "starting", "restarting", "stopping"}:
        _running_name = (
            _config_now["project_name"]
            if "project_name" in _config_now.keys() and _config_now["project_name"]
            else "aktif"
        )
        return jsonify(
            {
                "ok": False,
                "error": (
                    f"Project {_running_name} sedang berjalan. "
                    "Hentikan project tersebut sebelum menjalankan project lain."
                ),
            }
        ), 409
    if ctype == "restart" and _bot_now not in {"running", "crashed", "error"}:
        return jsonify(
            {
                "ok": False,
                "error": f"Restart tersedia setelah bot pernah berjalan (status saat ini: {_bot_now}). Gunakan Start Bot untuk menjalankan pertama kali.",
            }
        ), 409
    if ctype == "stop" and _bot_now not in {"running", "starting"}:
        return jsonify(
            {"ok": False, "error": f"Bot tidak sedang berjalan (status: {_bot_now}); tidak ada yang perlu dihentikan."}
        ), 409
    if ctype in {"start", "restart"}:
        status = "starting" if ctype == "start" else "restarting"
        db.execute(
            "UPDATE bot_configs SET bot_status = ?, bot_error = NULL, updated_at = ? WHERE user_id = ?",
            (status, db.iso(), user_id),
        )
    if ctype == "stop":
        db.execute(
            "UPDATE bot_configs SET bot_status = 'stopping', updated_at = ? WHERE user_id = ?", (db.iso(), user_id)
        )
    cursor = db.execute(
        "INSERT INTO bot_commands (user_id, session_id, type, status, created_at) VALUES (?, ?, ?, 'pending', ?)",
        (user_id, int(session["id"]), ctype, db.iso()),
    )
    command_id = int(cursor.lastrowid)
    db.add_activity(user_id, f"Perintah bot '{ctype}' dikirim ke Kocheng Runner.", "info", "bot")
    security.audit("bot_command_queued", f"type={ctype} command={command_id}")
    return jsonify(
        {"ok": True, "command_id": command_id, "message": f"Perintah {ctype} dikirim ke Kocheng Runner."}
    ), 202


@bp.post("/api/bot/console-input")
@security.login_required
@limiter.limit("60 per minute")
@api_errors
def api_bot_console_input():
    """Kirim teks pengguna ke stdin proses bot milik pengguna ini saja.

    Input hanya diantrekan (tabel khusus per sesi); Runner yang terhubung
    ke sesi tersebut menulisnya langsung ke stdin child process bot.
    Tidak ada shell yang terlibat di jalur mana pun.
    """
    data = request.get_json(silent=True) or {}
    text = str(data.get("text") or "")
    if len(text) > 1000:
        raise rdp.ConfigError("Input console terlalu panjang (maksimal 1000 karakter).")
    text = text.rstrip("\r\n")
    if not text.strip():
        raise rdp.ConfigError("Input console kosong.")
    user_id = int(g.user["id"])
    session = _active_session(user_id)
    if session is None:
        raise rdp.ConfigError("RDP belum aktif; input console tidak dapat dikirim.")
    config = _ensure_bot_config(user_id)
    if config["bot_status"] not in {"running", "starting"}:
        raise rdp.ConfigError("Bot tidak sedang berjalan; input console tidak dikirim.")
    agent = agent_tokens.token_for_session(int(session["id"]))
    if agent is None or agent["status"] != "active" or not _agent_online(agent, within_seconds=90):
        raise rdp.ConfigError("Kocheng Runner belum terhubung pada sesi ini; input console tidak dikirim.")
    cursor = db.execute(
        "INSERT INTO bot_stdin_queue (user_id, session_id, text, created_at) VALUES (?, ?, ?, ?)",
        (user_id, int(session["id"]), text, db.iso()),
    )
    # Isi input (mis. nomor telepon) tidak dicatat ke audit log.
    security.audit("bot_console_input_queued", f"len={len(text)} queue={int(cursor.lastrowid)}")
    return jsonify({"ok": True, "id": int(cursor.lastrowid), "message": "Input dikirim ke bot."}), 202


@bp.get("/api/bot/logs")
@security.login_required
@limiter.limit("120 per minute")
@api_errors
def api_bot_logs():
    user_id = int(g.user["id"])
    try:
        since_id = max(0, int(request.args.get("since_id", 0)))
    except (TypeError, ValueError):
        since_id = 0
    limit = min(500, max(1, int(request.args.get("limit", 200) or 200)))
    # Filter sesi opsional: tanpa filter, log sesi-sesi RDP lama tercampur
    # di Console sesi baru dan tampak seperti Runner restart berulang.
    try:
        session_filter = int(request.args.get("session_id") or 0)
    except (TypeError, ValueError):
        session_filter = 0
    # Muat awal (since_id=0, mis. setelah refresh halaman) WAJIB mengambil
    # baris TERBARU lalu mengurutkannya naik. Mengambil ASC dari awal
    # mengembalikan log instalasi pertama dan cursor meloncat ke ID
    # maksimum — semua log runtime sesudah baris ke-`limit` hilang
    # permanen dari Console (bug "refresh kembali ke log awal").
    where = "user_id = ? AND id > ?" + (" AND session_id = ?" if session_filter > 0 else "")
    where_params: tuple = (user_id, since_id) + ((session_filter,) if session_filter > 0 else ())
    if since_id == 0:
        rows = db.query_all(
            "SELECT id, session_id, ts, stream, line, created_at FROM ("
            f"SELECT id, session_id, ts, stream, line, created_at FROM bot_logs WHERE {where} "
            "ORDER BY id DESC LIMIT ?) ORDER BY id ASC",
            (*where_params, limit),
        )
    else:
        rows = db.query_all(
            "SELECT id, session_id, ts, stream, line, created_at FROM bot_logs "
            f"WHERE {where} ORDER BY id ASC LIMIT ?",
            (*where_params, limit),
        )
    if session_filter > 0:
        latest = db.query_one(
            "SELECT COALESCE(MAX(id), 0) AS m FROM bot_logs WHERE user_id = ? AND session_id = ?",
            (user_id, session_filter),
        )
    else:
        latest = db.query_one("SELECT COALESCE(MAX(id), 0) AS m FROM bot_logs WHERE user_id = ?", (user_id,))
    return jsonify(
        {
            "ok": True,
            "lines": [dict(r) for r in rows],
            "latest_id": int(latest["m"]),
            "session_id": session_filter or None,
        }
    )


# ---------------------------------------------------------------------------
# File Manager (filesystem lokal panel, terisolasi per user)
# ---------------------------------------------------------------------------
@bp.get("/api/bot/files")
@security.login_required
@limiter.limit("120 per minute")
@api_errors
def api_bot_files():
    logical = normalize_logical_path(request.args.get("path", ""))
    _ensure_local_project(int(g.user["id"]), migrate=True)
    return jsonify({"ok": True, "path": logical, "items": _children(int(g.user["id"]), logical)})


def _check_quota(user_id: int, incoming_bytes: int, incoming_files: int) -> None:
    count, total = _current_size(user_id)
    if count + incoming_files > _max_files():
        raise rdp.ConfigError(f"Jumlah file project melebihi batas ({_max_files()}). Hapus file lama terlebih dahulu.")
    if total + incoming_bytes > _quota_bytes():
        raise rdp.ConfigError(
            f"Kuota penyimpanan project melebihi batas ({_quota_bytes() // (1024 * 1024)} MB per pengguna)."
        )


@bp.post("/api/bot/files/upload")
@security.login_required
@limiter.limit("20 per minute")
@api_errors
@_fm_locked
def api_bot_upload():
    user_id = int(g.user["id"])
    content_length = request.content_length or 0
    if content_length > _upload_limit() + 2 * 1024 * 1024:
        return jsonify(
            {
                "ok": False,
                "error": f"Ukuran upload melebihi batas ({_upload_limit() // (1024 * 1024)} MB per file). Kecilkan arsip atau unggah beberapa file terpisah.",
            }
        ), 413
    logical_dir = normalize_logical_path(request.form.get("path", ""))
    # Perilaku default permanen: upload baru SELALU mengganti seluruh
    # isi workspace (setelah staging tervalidasi) — tidak ada pencampuran
    # dengan project lama dan tidak ada setting tambahan bagi pengguna.
    replace_project = True
    files = request.files.getlist("files") or request.files.getlist("file")
    if not files:
        raise rdp.ConfigError("Tidak ada file yang diunggah.")
    _ensure_local_project(user_id)
    # Validasi semua file dulu (nama, ukuran, konflik) — tidak ada
    # penulisan apa pun bila batch ini akan ditolak.
    staged: list[tuple[str, bytes]] = []
    conflicts: list[str] = []
    skipped: list[str] = []
    incoming = 0
    for storage in files:
        name = Path(storage.filename or "").name.strip()
        if not name or name in {".", ".."}:
            raise rdp.ConfigError("Nama file tidak valid.")
        data = storage.read()
        if len(data) > _upload_limit():
            raise rdp.ConfigError(f"File {name} melebihi batas upload ({_upload_limit() // (1024 * 1024)} MB).")
        logical = f"{logical_dir}/{name}" if logical_dir else name
        dest = _resolve(user_id, logical)
        if dest.exists() and not replace_project:
            if dest.is_file() and hashlib.sha256(dest.read_bytes()).hexdigest() == hashlib.sha256(data).hexdigest():
                skipped.append(name)
                continue
            conflicts.append(name)
            continue
        if dest.is_dir() and not replace_project:
            conflicts.append(name)
            continue
        staged.append((logical, data))
        incoming += len(data)
    if conflicts:
        raise rdp.ConfigError(
            "File berikut sudah ada dengan isi berbeda (tidak ditimpa): " + ", ".join(sorted(set(conflicts)))
        )
    if replace_project:
        # Mode ganti project: staging ditulis penuh dulu, workspace lama
        # dibersihkan, lalu hasil staging dipindahkan sekaligus.
        if len(staged) > _max_files() or incoming > _quota_bytes():
            raise rdp.ConfigError("Upload replacement melebihi kuota penyimpanan project.")
        _apply_staged_replace(user_id, staged)
        warnings = [Path(logical).name for logical, _data in staged if _is_sensitive(logical)]
        for logical, _data in staged:
            if _is_sensitive(logical):
                try:
                    _resolve(user_id, logical).chmod(0o600)
                except OSError:
                    pass
        uploaded = [
            {"name": Path(logical).name, "path": logical, "size_bytes": len(data)} for logical, data in staged
        ]
        db.add_activity(user_id, f"Project diganti dengan {len(uploaded)} file upload baru.", "success", "bot")
        security.audit("bot_project_replaced_upload", f"count={len(uploaded)} dir={logical_dir or '.'}")
        detected_note = _apply_auto_runtime_version(user_id)
        return jsonify(
            {
                "ok": True,
                "uploaded": uploaded,
                "warnings": warnings,
                "detected_version": detected_note,
                "message": f"Project lama diganti: {len(uploaded)} file berhasil diunggah."
                + (f" Versi runtime terdeteksi: {detected_note}." if detected_note else "")
                + _warn_suffix(warnings),
            }
        )
    _check_quota(user_id, incoming, len(staged))
    uploaded: list[dict[str, Any]] = []
    warnings: list[str] = []
    for logical, data in staged:
        dest = _resolve(user_id, logical)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".tmp-upload")
        tmp.write_bytes(data)
        tmp.replace(dest)
        if _is_sensitive(logical):
            warnings.append(Path(logical).name)
            try:
                dest.chmod(0o600)
            except OSError:
                pass
        uploaded.append({"name": Path(logical).name, "path": logical, "size_bytes": len(data)})
    db.add_activity(user_id, f"{len(uploaded)} file diunggah ke project bot.", "success", "bot")
    security.audit("bot_files_uploaded", f"count={len(uploaded)} skipped={len(skipped)} dir={logical_dir or '.'}")
    detected_note = _apply_auto_runtime_version(user_id)
    message = f"{len(uploaded)} file berhasil diunggah." + (
        f" {len(skipped)} file identik dilewati." if skipped else ""
    ) + (f" Versi runtime terdeteksi: {detected_note}." if detected_note else "")
    return jsonify(
        {"ok": True, "uploaded": uploaded, "warnings": warnings, "message": message + _warn_suffix(warnings)}
    )


@bp.post("/api/bot/files/extract")
@security.login_required
@limiter.limit("10 per minute")
@api_errors
@_fm_locked
def api_bot_extract():
    user_id = int(g.user["id"])
    data = request.get_json(silent=True) or {}
    logical_zip = normalize_logical_path(data.get("path", ""))
    # Ekstraksi juga selalu mengganti workspace (setelah arsip tervalidasi
    # penuh di staging) — sama seperti upload.
    replace_project = True
    if not logical_zip.lower().endswith(".zip"):
        raise rdp.ConfigError("Hanya file .zip yang dapat diekstrak.")
    _ensure_local_project(user_id)
    zip_path = _resolve(user_id, logical_zip)
    if not zip_path.is_file():
        raise rdp.ConfigError("File ZIP tidak ditemukan di project.")
    max_bytes = int(_cfg("BOT_MAX_EXTRACT_BYTES", 200 * 1024 * 1024) or 200 * 1024 * 1024)
    max_files = _max_files()
    dest_dir = logical_zip.rsplit("/", 1)[0] if "/" in logical_zip else ""
    staged: list[tuple[str, bytes]] = []
    conflicts: list[str] = []
    skipped: list[str] = []
    total_incoming = 0
    try:
        with zipfile.ZipFile(zip_path) as archive:
            infos = [i for i in archive.infolist() if not i.is_dir()]
            if len(infos) > max_files:
                raise rdp.ConfigError(f"ZIP berisi terlalu banyak file (maks {max_files}).")
            for info in infos:
                # Tolak symlink tautan berbahaya dari arsip.
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    raise rdp.ConfigError(f"ZIP berisi symbolic link yang ditolak: {info.filename}")
                arc = info.filename.replace("\\", "/")
                if arc.startswith("/") or _DRIVE_RE.search(arc) or ".." in arc.split("/"):
                    raise rdp.ConfigError(f"ZIP berisi path tidak aman: {info.filename}")
                arc = normalize_logical_path(arc)
                if not arc:
                    continue
                content = archive.read(info.filename)
                if len(content) > _upload_limit():
                    raise rdp.ConfigError(f"File {arc} di dalam ZIP melebihi batas ukuran per file.")
                total_incoming += len(content)
                if total_incoming > max_bytes:
                    raise rdp.ConfigError("Ukuran hasil ekstraksi melebihi batas yang diizinkan.")
                target = f"{dest_dir}/{arc}" if dest_dir else arc
                dest = _resolve(user_id, target)
                if dest.exists() and not replace_project:
                    if (
                        dest.is_file()
                        and hashlib.sha256(dest.read_bytes()).hexdigest() == hashlib.sha256(content).hexdigest()
                    ):
                        skipped.append(target)
                        continue
                    conflicts.append(target)
                    continue
                staged.append((target, content))
    except zipfile.BadZipFile as exc:
        raise rdp.ConfigError("File bukan arsip ZIP yang valid atau arsip rusak.") from exc
    if conflicts:
        raise rdp.ConfigError(
            "Ekstraksi dibatalkan, file berikut sudah ada dengan isi berbeda (tidak ditimpa): "
            + ", ".join(sorted(set(conflicts))[:8])
        )
    if not staged and not skipped:
        raise rdp.ConfigError("ZIP kosong; tidak ada file yang diekstrak.")
    if replace_project:
        # Ekstrak & ganti project: staging penuh dulu, lalu workspace
        # lama dibersihkan dan hasil staging dipindahkan sekaligus —
        # isi lama tidak bercampur dengan project hasil ZIP.
        if total_incoming > _quota_bytes():
            raise rdp.ConfigError("Hasil ekstraksi melebihi kuota penyimpanan project.")
        _apply_staged_replace(user_id, staged)
        warnings = [Path(logical).name for logical, _c in staged if _is_sensitive(logical)]
        for logical, _c in staged:
            if _is_sensitive(logical):
                try:
                    _resolve(user_id, logical).chmod(0o600)
                except OSError:
                    pass
        db.add_activity(
            user_id,
            f"{logical_zip} diekstrak sebagai pengganti project ({len(staged)} file).",
            "success",
            "bot",
        )
        security.audit("bot_zip_extracted_replace", f"name={logical_zip} files={len(staged)}")
        detected_note = _apply_auto_runtime_version(user_id)
        return jsonify(
            {
                "ok": True,
                "extracted": len(staged),
                "skipped": 0,
                "warnings": warnings,
                "detected_version": detected_note,
                "message": f"Project diganti dengan hasil ekstraksi: {len(staged)} file berhasil diekstrak."
                + (f" Versi runtime terdeteksi: {detected_note}." if detected_note else "")
                + _warn_suffix(warnings),
            }
        )
    _check_quota(user_id, total_incoming, len(staged))
    warnings: list[str] = []
    for logical, content in staged:
        dest = _resolve(user_id, logical)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".tmp-extract")
        tmp.write_bytes(content)
        tmp.replace(dest)
        if _is_sensitive(logical):
            warnings.append(Path(logical).name)
            try:
                dest.chmod(0o600)
            except OSError:
                pass
    db.add_activity(
        user_id,
        f"{logical_zip} diekstrak lokal ({len(staged)} file baru, {len(skipped)} identik dilewati).",
        "success",
        "bot",
    )
    security.audit("bot_zip_extracted", f"name={logical_zip} files={len(staged)}")
    detected_note = _apply_auto_runtime_version(user_id)
    message = f"{len(staged)} file berhasil diekstrak." + (f" {len(skipped)} file identik dilewati." if skipped else "") + (
        f" Versi runtime terdeteksi: {detected_note}." if detected_note else ""
    )
    return jsonify(
        {
            "ok": True,
            "extracted": len(staged),
            "skipped": len(skipped),
            "warnings": warnings,
            "detected_version": detected_note,
            "message": message + _warn_suffix(warnings),
        }
    )


@bp.get("/api/bot/files/download")
@security.login_required
@limiter.limit("30 per minute")
@api_errors
def api_bot_download():
    user_id = int(g.user["id"])
    logical = normalize_logical_path(request.args.get("path", ""))
    if not logical:
        raise rdp.ConfigError("Pilih file atau folder terlebih dahulu.")
    _ensure_local_project(user_id)
    target = _resolve(user_id, logical)
    if target.is_file():
        return send_file(target, as_attachment=True, download_name=Path(logical).name)
    if not target.is_dir():
        raise rdp.ConfigError("File atau folder tidak ditemukan di project.")
    max_bytes = int(_cfg("BOT_MAX_DOWNLOAD_BYTES", 100 * 1024 * 1024) or 100 * 1024 * 1024)
    files = [p for p in target.rglob("*") if p.is_file()]
    total = sum(p.stat().st_size for p in files)
    if total > max_bytes:
        raise rdp.ConfigError("Ukuran folder melebihi batas download ZIP.")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for file_path in files:
            archive.write(file_path, str(file_path.relative_to(target)))
    buffer.seek(0)
    return send_file(buffer, mimetype="application/zip", as_attachment=True, download_name=f"{Path(logical).name}.zip")


@bp.post("/api/bot/files/action")
@security.login_required
@limiter.limit("30 per minute")
@api_errors
@_fm_locked
def api_bot_file_action():
    user_id = int(g.user["id"])
    data = request.get_json(silent=True) or {}
    action = str(data.get("action") or "").strip().lower()
    logical = normalize_logical_path(data.get("path", ""))
    _ensure_local_project(user_id)
    if action == "mkdir":
        if not logical:
            raise rdp.ConfigError("Nama folder wajib diisi.")
        dest = _resolve(user_id, logical)
        if dest.exists():
            raise rdp.ConfigError("Folder/file dengan nama tersebut sudah ada.")
        dest.mkdir(parents=True)
        message = f"Folder {logical} dibuat."
    elif action == "delete":
        if not logical:
            raise rdp.ConfigError("Tidak ada yang dihapus.")
        target = _resolve(user_id, logical)
        if not target.exists():
            raise rdp.ConfigError("File atau folder tidak ditemukan di project.")
        if target.is_dir():
            shutil.rmtree(target)
        else:
            target.unlink()
        message = f"{logical} dihapus."
    elif action == "delete_all":
        # Hapus seluruh isi workspace project user ini saja. Path dari
        # frontend diabaikan: target selalu root project milik sendiri.
        deleted_files, deleted_dirs, errors = _clear_project_contents(user_id)
        message = (
            f"{deleted_files} file dan {deleted_dirs} folder dihapus dari project."
            + (f" Sebagian gagal: {'; '.join(errors[:5])}" if errors else "")
        )
        db.add_activity(user_id, message, "warning" if errors else "info", "bot")
        security.audit("bot_delete_all", f"files={deleted_files} dirs={deleted_dirs} errors={len(errors)}")
        return jsonify(
            {
                "ok": True,
                "message": message,
                "deleted_files": deleted_files,
                "deleted_dirs": deleted_dirs,
                "errors": errors[:10],
            }
        )
    elif action == "rename":
        new_name_raw = normalize_logical_path(data.get("new_name", ""))
        if not logical or not new_name_raw or "/" in new_name_raw:
            raise rdp.ConfigError("Nama baru harus satu nama file/folder tanpa garis miring.")
        parent = logical.rsplit("/", 1)[0] if "/" in logical else ""
        target_logical = f"{parent}/{new_name_raw}" if parent else new_name_raw
        source = _resolve(user_id, logical)
        dest = _resolve(user_id, target_logical)
        if not source.exists():
            raise rdp.ConfigError("File atau folder tidak ditemukan di project.")
        if target_logical == logical:
            raise rdp.ConfigError("Nama baru sama dengan nama lama.")
        if dest.exists():
            raise rdp.ConfigError("Nama tujuan sudah digunakan.")
        source.rename(dest)
        message = f"{logical} diganti nama menjadi {target_logical}."
    else:
        raise rdp.ConfigError("Aksi file tidak valid.")
    db.add_activity(user_id, message, "info", "bot")
    security.audit("bot_file_action", f"action={action} path={logical}")
    return jsonify({"ok": True, "message": message})


# ---------------------------------------------------------------------------
# Kocheng Runner agent API (token per sesi) + transfer project saat deploy
# ---------------------------------------------------------------------------
def _agent_auth():
    token = request.headers.get("X-Agent-Token", "")
    if not token:
        auth = request.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()
    row = agent_tokens.lookup_by_token(token)
    if row is None:
        return None
    expires = db.parse_iso(row["session_expires_at"])
    if expires and expires <= db.utcnow():
        return None
    # Runner hanya sah selama sesi RDP-nya hidup. Sesi yang sudah
    # completed/cancelled/expired menolak token-nya walau expires_at sesi
    # belum lewat — command untuk sesi mati tidak boleh dieksekusi.
    session_status = row["session_status"]
    if session_status not in (rdp.ACTIVE_RUN_STATUSES | {rdp.PROVISIONING_STATUS}):
        return None
    # Instance identity persisten Runner (header pada semua request agent):
    # simpan instance terakhir agar dashboard bisa membedakan restart
    # proses dari instance baru yang sesungguhnya.
    instance_id = (request.headers.get("X-Agent-Instance-Id", "") or "")[:64] or None
    if instance_id:
        try:
            db.execute(
                "UPDATE bot_agent_tokens SET instance_id = ? WHERE id = ?",
                (instance_id, int(row["id"])),
            )
        except Exception:
            pass  # DB belum termigrasi: heartbeat tetap jalan tanpa instance
    return row


def _agent_config_payload(user_id: int) -> dict[str, Any]:
    config = _ensure_bot_config(user_id)
    return {
        "runtime": config["runtime"],
        "entry_point": config["entry_point"],
        "auto_start": bool(config["auto_start"]),
        "node_version": config["node_version"] if "node_version" in config.keys() else None,
        "python_version": config["python_version"] if "python_version" in config.keys() else None,
        "project_subdir": PROJECT_SUBDIR,
    }


@bp.post("/api/agent3/register")
@limiter.limit("120 per minute")
def agent_register():
    row = _agent_auth()
    if row is None:
        return jsonify({"ok": False, "error": "Token agent tidak valid."}), 401
    data = request.get_json(silent=True) or {}
    instance_id = str(data.get("instance_id") or "")[:64] or None
    try:
        db.execute(
            "UPDATE bot_agent_tokens SET last_seen_at = ?, hostname = ?, run_id = ?, agent_version = ?, instance_id = COALESCE(?, instance_id) WHERE id = ?",
            (
                db.iso(),
                str(data.get("hostname") or "")[:120] or None,
                str(data.get("run_id") or "")[:64] or None,
                str(data.get("agent_version") or "")[:32] or None,
                instance_id,
                int(row["id"]),
            ),
        )
    except Exception:
        db.execute(
            "UPDATE bot_agent_tokens SET last_seen_at = ?, hostname = ?, run_id = ?, agent_version = ? WHERE id = ?",
            (
                db.iso(),
                str(data.get("hostname") or "")[:120] or None,
                str(data.get("run_id") or "")[:64] or None,
                str(data.get("agent_version") or "")[:32] or None,
                int(row["id"]),
            ),
        )
    return jsonify(
        {"ok": True, "session_id": int(row["session_id"]), "config": _agent_config_payload(int(row["user_id"]))}
    )


@bp.get("/api/agent3/poll")
@limiter.limit("600 per minute")
def agent_poll():
    row = _agent_auth()
    if row is None:
        return jsonify({"ok": False, "error": "Token agent tidak valid."}), 401
    db.execute("UPDATE bot_agent_tokens SET last_seen_at = ? WHERE id = ?", (db.iso(), int(row["id"])))
    commands = db.query_all(
        "SELECT id, type FROM bot_commands WHERE session_id = ? AND status = 'pending' ORDER BY id ASC LIMIT 5",
        (int(row["session_id"]),),
    )
    delivered = []
    for command in commands:
        db.execute(
            "UPDATE bot_commands SET status = 'delivered', delivered_at = ? WHERE id = ? AND status = 'pending'",
            (db.iso(), int(command["id"])),
        )
        delivered.append({"id": int(command["id"]), "type": command["type"]})
    # Input console (stdin bot) untuk sesi ini: ditandai terkirim saat
    # diambil Runner, sama seperti semantik command. Isolasi per sesi
    # dijamin oleh filter session_id di sini dan saat pengantrean.
    inputs: list[dict[str, Any]] = []
    try:
        pending_inputs = db.query_all(
            "SELECT id, text FROM bot_stdin_queue WHERE session_id = ? AND delivered_at IS NULL "
            "ORDER BY id ASC LIMIT 5",
            (int(row["session_id"]),),
        )
    except Exception:
        pending_inputs = []
    for item in pending_inputs:
        db.execute(
            "UPDATE bot_stdin_queue SET delivered_at = ? WHERE id = ? AND delivered_at IS NULL",
            (db.iso(), int(item["id"])),
        )
        inputs.append({"id": int(item["id"]), "text": item["text"]})
    return jsonify(
        {
            "ok": True,
            "commands": delivered,
            "inputs": inputs,
            "config": _agent_config_payload(int(row["user_id"])),
            "server_time": db.iso(),
        }
    )


@bp.get("/api/agent3/config")
@limiter.limit("120 per minute")
def agent_config():
    row = _agent_auth()
    if row is None:
        return jsonify({"ok": False, "error": "Token agent tidak valid."}), 401
    return jsonify({"ok": True, "config": _agent_config_payload(int(row["user_id"]))})


def _project_manifest(user_id: int) -> list[dict[str, Any]]:
    _ensure_local_project(user_id)
    root = _project_root(user_id)
    manifest: list[dict[str, Any]] = []
    for file_path in _iter_project_files(user_id):
        logical = str(file_path.relative_to(root)).replace("\\", "/")
        digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
        manifest.append({"path": logical, "size": file_path.stat().st_size, "sha256": digest})
    return manifest


@bp.get("/api/agent3/project/manifest")
@limiter.limit("60 per minute")
def agent_project_manifest():
    row = _agent_auth()
    if row is None:
        return jsonify({"ok": False, "error": "Token agent tidak valid."}), 401
    files = _project_manifest(int(row["user_id"]))
    # version_id mengidentifikasi versi project persis (path+hash+ukuran
    # semua file): File Manager, storage persisten, dan workspace RDP
    # dirujuk ke versi yang sama; runner mencatatnya saat sinkron.
    version_digest = hashlib.sha256()
    for entry in files:
        version_digest.update(f"{entry['path']}:{entry['sha256']}:{entry['size']}\n".encode())
    return jsonify(
        {
            "ok": True,
            "files": files,
            "version_id": version_digest.hexdigest(),
            "total_bytes": sum(f["size"] for f in files),
            "quota_bytes": _quota_bytes(),
        }
    )


@bp.get("/api/agent3/project/archive")
@limiter.limit("30 per minute")
def agent_project_archive():
    """Seluruh project sebagai satu ZIP (satu request, bukan per file)."""
    row = _agent_auth()
    if row is None:
        return jsonify({"ok": False, "error": "Token agent tidak valid."}), 401
    user_id = int(row["user_id"])
    _ensure_local_project(user_id)
    import os
    import tempfile

    root = _project_root(user_id)
    files = _iter_project_files(user_id)
    total = sum(f.stat().st_size for f in files)
    if total > _quota_bytes():
        return jsonify({"ok": False, "error": "Ukuran project melebihi kuota."}), 413
    tmp = tempfile.NamedTemporaryFile(dir=_user_root(user_id), suffix=".zip", delete=False)
    tmp_path = tmp.name
    tmp.close()
    try:
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for file_path in files:
                archive.write(file_path, str(file_path.relative_to(root)).replace("\\", "/"))
    except Exception:
        os.unlink(tmp_path)
        raise
    response = send_file(
        tmp_path,
        mimetype="application/zip",
        as_attachment=True,
        download_name="bot-project.zip",
        conditional=True,
    )

    def _cleanup(_resp=None):
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        return _resp

    from flask import after_this_request

    @after_this_request
    def _cleanup_hook(resp):
        return _cleanup(resp)

    return response


@bp.get("/api/agent3/project/file")
@limiter.limit("600 per minute")
def agent_project_file():
    row = _agent_auth()
    if row is None:
        return jsonify({"ok": False, "error": "Token agent tidak valid."}), 401
    try:
        logical = normalize_logical_path(request.args.get("path", ""))
    except rdp.ConfigError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    if not logical:
        return jsonify({"ok": False, "error": "Path file wajib diisi."}), 400
    _ensure_local_project(int(row["user_id"]))
    target = _resolve(int(row["user_id"]), logical)
    if not target.is_file():
        return jsonify({"ok": False, "error": "File tidak ditemukan di project."}), 404
    return send_file(target, mimetype="application/octet-stream", conditional=True)


# ---------------------------------------------------------------------------
# Persistent data RDP: arsip zip di storage panel (BUKAN repository Git)
# ---------------------------------------------------------------------------
@bp.get("/api/agent3/persistent/archive")
@limiter.limit("60 per minute")
def agent_persistent_archive():
    """Unduh arsip persistent-data terakhir untuk direstore runner.

    404 berarti belum ada arsip; runner memulai sesi dengan data kosong.
    """
    row = _agent_auth()
    if row is None:
        return jsonify({"ok": False, "error": "Token agent tidak valid."}), 401
    data = rdp_storage.read_archive(int(row["user_id"]))
    if data is None:
        return jsonify({"ok": False, "error": "Belum ada arsip persistent data."}), 404
    return send_file(
        io.BytesIO(data),
        mimetype="application/zip",
        as_attachment=True,
        download_name="persistent-data.zip",
        conditional=False,
    )


@bp.post("/api/agent3/persistent/archive")
@limiter.limit("30 per minute")
def agent_persistent_upload():
    """Terima snapshot persistent-data (raw zip body) dari runner.

    Validasi anti zip-slip, batas ukuran/jumlah file, lalu tulis atomik ke
    storage panel. Data tidak pernah menyentuh repository Git sehingga tidak
    ada secret/personal data yang dapat memicu push protection.
    """
    row = _agent_auth()
    if row is None:
        return jsonify({"ok": False, "error": "Token agent tidak valid."}), 401
    limit = rdp_storage.max_compressed_bytes()
    if request.content_length is not None and request.content_length > limit:
        return jsonify({"ok": False, "error": "Ukuran arsip melebihi batas."}), 413
    data = request.get_data(cache=False)
    if not data:
        return jsonify({"ok": False, "error": "Body arsip kosong."}), 400
    if len(data) > limit:
        return jsonify({"ok": False, "error": "Ukuran arsip melebihi batas."}), 413
    user_id = int(row["user_id"])
    try:
        info = rdp_storage.save_archive(user_id, data)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except OSError:
        current_app.logger.exception("Gagal menyimpan arsip persistent user=%s", user_id)
        return jsonify({"ok": False, "error": "Arsip persistent tidak dapat disimpan di panel."}), 500
    return jsonify(
        {
            "ok": True,
            "file_count": int(info.get("file_count") or 0),
            "size_bytes": int(info.get("size_bytes") or 0),
            "sha256": info.get("sha256"),
        }
    )


_DEPS_STATUSES = {"preparing", "installing", "validating", "success", "failed", "interrupted"}
_DEPS_ACTIVE_STATUSES = {"preparing", "installing", "validating"}
_DEPS_GRACE_MAX_MINUTES = 15
_DEPS_STALE_SECONDS = 180


def _deps_int(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _record_deps_progress(user_id: int, payload: Any) -> None:
    """Simpan progres instalasi dependency dari payload [DEPS-PROGRESS].

    Payload berasal dari KochRunner yang membaca filesystem runner secara
    nyata. Status akhir hanya ditulis Runner setelah package manager benar
    berjalan; panel tidak pernah menyimpulkan sukses dari angka paket.
    """
    if not isinstance(payload, dict):
        return
    status = str(payload.get("status") or "").strip().lower()
    if status not in _DEPS_STATUSES:
        return
    config = _ensure_bot_config(user_id)
    updates: dict[str, Any] = {"deps_status": status, "deps_updated_at": db.iso()}
    if status in _DEPS_ACTIVE_STATUSES and config["deps_status"] not in _DEPS_ACTIVE_STATUSES:
        # Instalasi baru: kuota grace dimulai lagi untuk instalasi ini.
        updates["deps_started_at"] = db.iso()
        updates["deps_grace_minutes"] = 0
        updates["deps_exit_code"] = None
        updates["deps_error"] = None
    if payload.get("runtime") in {"node", "python"}:
        updates["deps_runtime"] = payload["runtime"]
    updates["deps_done_packages"] = _deps_int(payload.get("done_packages"))
    updates["deps_total_packages"] = _deps_int(payload.get("total_packages"))
    percent = _deps_int(payload.get("percent"))
    updates["deps_percent"] = max(0, min(100, percent)) if percent is not None else None
    updates["deps_current_package"] = (str(payload.get("current_package") or "")[:200] or None)
    updates["deps_elapsed_s"] = _deps_int(payload.get("elapsed_s"))
    updates["deps_eta_s"] = _deps_int(payload.get("eta_s"))
    if "exit_code" in payload:
        updates["deps_exit_code"] = _deps_int(payload.get("exit_code"))
    if payload.get("error"):
        updates["deps_error"] = str(payload["error"])[:500]
    elif status == "success":
        updates["deps_error"] = None
    assignments = ", ".join(f"{col} = ?" for col in updates)
    db.execute(
        f"UPDATE bot_configs SET {assignments}, updated_at = ? WHERE user_id = ?",
        (*updates.values(), db.iso(), user_id),
    )


def _mark_deps_interrupted(user_id: int, reason: str) -> None:
    db.execute(
        "UPDATE bot_configs SET deps_status = 'interrupted', deps_error = ?, deps_current_package = NULL, deps_updated_at = ?, updated_at = ? "
        "WHERE user_id = ? AND deps_status IN ('preparing', 'installing', 'validating')",
        (str(reason)[:500], db.iso(), db.iso(), user_id),
    )


def _deps_payload(user_id: int, config, *, session, agent, active_command) -> dict[str, Any] | None:
    """Status instalasi dependency untuk UI, termasuk status basi yang jujur.

    Runner yang mati di tengah instalasi tidak pernah mengirim payload
    akhir, jadi status 'installing' yang tersimpan tidak boleh ditampilkan
    selamanya: bila agent tidak lagi online secara wajar ATAU tidak ada
    command aktif pada sesi berjalan ATAU payload terakhir sudah terlalu
    tua, status diturunkan menjadi 'interrupted' (sekali, persisten).
    """
    if config is None or "deps_status" not in config.keys() or not config["deps_status"]:
        return None
    status = str(config["deps_status"])
    error = config["deps_error"] if "deps_error" in config.keys() else None
    if status in _DEPS_ACTIVE_STATUSES:
        updated = db.parse_iso(config["deps_updated_at"]) if "deps_updated_at" in config.keys() else None
        updated_age = (db.utcnow() - updated).total_seconds() if updated else None
        agent_fresh = _agent_online(agent, within_seconds=120)
        reason = None
        if session is None:
            reason = "Sesi RDP berakhir saat instalasi dependency masih berjalan; instalasi terhenti sebelum selesai."
        elif active_command is None:
            reason = "Perintah bot tidak lagi aktif di Kocheng Runner saat instalasi dependency dilaporkan berjalan."
        elif not agent_fresh:
            reason = "Kocheng Runner berhenti memberi kabar saat instalasi dependency masih berjalan; instalasi dianggap terhenti."
        elif updated_age is not None and updated_age > _DEPS_STALE_SECONDS:
            reason = "Tidak ada kabar progres instalasi dari Kocheng Runner; instalasi dianggap terhenti."
        if reason:
            _mark_deps_interrupted(user_id, reason)
            status = "interrupted"
            error = reason
    if status == "success":
        # Instalasi SELESAI bukan indikator aktif: tidak dikembalikan ke
        # UI sama sekali (riwayat sukses tetap di log/Activity). Dengan
        # ini refresh setelah selesai tidak pernah memunculkan kembali
        # kartu instalasi, dan status "running" hanya milik job yang
        # benar-benar aktif.
        return None
    percent = _deps_int(config["deps_percent"]) if "deps_percent" in config.keys() else None
    done = _deps_int(config["deps_done_packages"]) if "deps_done_packages" in config.keys() else None
    total = _deps_int(config["deps_total_packages"]) if "deps_total_packages" in config.keys() else None
    if status in _DEPS_ACTIVE_STATUSES and percent is not None:
        percent = min(99, percent)
    if status in {"failed", "interrupted"} and percent is not None:
        percent = min(99, percent)
    return {
        "status": status,
        "runtime": config["deps_runtime"] if "deps_runtime" in config.keys() else None,
        "done_packages": done,
        "total_packages": total,
        "percent": percent,
        # current_package hanya bermakna saat instalasi aktif; pada status
        # terminal nama paket terakhir yang basi (mis. dari progres awal)
        # tidak boleh tampil seolah instalasi masih berjalan.
        "current_package": (
            config["deps_current_package"]
            if "deps_current_package" in config.keys() and status in _DEPS_ACTIVE_STATUSES
            else None
        ),
        "elapsed_s": _deps_int(config["deps_elapsed_s"]) if "deps_elapsed_s" in config.keys() else None,
        "eta_s": _deps_int(config["deps_eta_s"]) if "deps_eta_s" in config.keys() else None,
        "exit_code": _deps_int(config["deps_exit_code"]) if "deps_exit_code" in config.keys() else None,
        "error": error,
        "started_at": config["deps_started_at"] if "deps_started_at" in config.keys() else None,
        "updated_at": config["deps_updated_at"] if "deps_updated_at" in config.keys() else None,
        "grace_used_minutes": int(config["deps_grace_minutes"] or 0) if "deps_grace_minutes" in config.keys() else 0,
    }


def _apply_bot_status(user_id: int, status_data: dict[str, Any]) -> None:
    updates: dict[str, Any] = {}
    bot_status = str(status_data.get("bot_status") or "").strip().lower()
    if bot_status in BOT_STATUSES:
        updates["bot_status"] = bot_status
    if status_data.get("pid") is not None:
        try:
            updates["bot_pid"] = int(status_data["pid"]) or None
        except (TypeError, ValueError):
            pass
    if status_data.get("started_at"):
        updates["bot_started_at"] = str(status_data["started_at"])[:64]
    if "exit_code" in status_data:
        try:
            updates["bot_exit_code"] = int(status_data["exit_code"]) if status_data["exit_code"] is not None else None
        except (TypeError, ValueError):
            pass
    if "error" in status_data:
        updates["bot_error"] = (str(status_data["error"])[:500] or None) if status_data["error"] else None
    for key, column in (
        ("cpu_percent", "bot_cpu_percent"),
        ("mem_mb", "bot_mem_mb"),
        ("mem_percent", "bot_mem_percent"),
    ):
        if status_data.get(key) is not None:
            try:
                updates[column] = float(status_data[key])
            except (TypeError, ValueError):
                pass
    if not updates:
        return
    assignments = ", ".join(f"{col} = ?" for col in updates)
    db.execute(
        f"UPDATE bot_configs SET {assignments}, updated_at = ? WHERE user_id = ?",
        (*updates.values(), db.iso(), user_id),
    )


@bp.post("/api/agent3/events")
@limiter.limit("600 per minute")
def agent_events():
    row = _agent_auth()
    if row is None:
        return jsonify({"ok": False, "error": "Token agent tidak valid."}), 401
    data = request.get_json(silent=True) or {}
    user_id = int(row["user_id"])
    db.execute("UPDATE bot_agent_tokens SET last_seen_at = ? WHERE id = ?", (db.iso(), int(row["id"])))
    lines = data.get("logs") or []
    now = db.iso()
    for item in lines[:200]:
        if not isinstance(item, dict):
            continue
        line = str(item.get("line") or "")[:2000]
        if not line:
            continue
        stream = str(item.get("stream") or "stdout")
        if stream not in {"stdout", "stderr", "system", "user"}:
            stream = "stdout"
        if line.startswith("[DEPS-PROGRESS] "):
            try:
                _record_deps_progress(user_id, json.loads(line[len("[DEPS-PROGRESS] "):]))
            except (ValueError, TypeError):
                pass
        db.execute(
            "INSERT INTO bot_logs (user_id, session_id, ts, stream, line, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, int(row["session_id"]), str(item.get("ts") or "")[:64] or None, stream, line, now),
        )
    retention = int(_cfg("BOT_LOG_RETENTION", 2000) or 2000)
    threshold = db.query_one(
        "SELECT id FROM bot_logs WHERE user_id = ? ORDER BY id DESC LIMIT 1 OFFSET ?",
        (user_id, max(0, retention - 1)),
    )
    if threshold is not None:
        db.execute("DELETE FROM bot_logs WHERE user_id = ? AND id < ?", (user_id, int(threshold["id"])))
    if isinstance(data.get("status"), dict):
        _apply_bot_status(user_id, data["status"])
    return jsonify({"ok": True})


@bp.post("/api/agent3/result")
@limiter.limit("120 per minute")
def agent_result():
    row = _agent_auth()
    if row is None:
        return jsonify({"ok": False, "error": "Token agent tidak valid."}), 401
    data = request.get_json(silent=True) or {}
    try:
        command_id = int(data.get("command_id") or 0)
    except (TypeError, ValueError):
        command_id = 0
    command = db.query_one(
        "SELECT * FROM bot_commands WHERE id = ? AND session_id = ?",
        (command_id, int(row["session_id"])),
    )
    if command is None:
        return jsonify({"ok": False, "error": "Perintah tidak ditemukan untuk sesi ini."}), 404
    ok = bool(data.get("ok"))
    error = (str(data.get("error") or "")[:500] or None) if not ok else None
    db.execute(
        "UPDATE bot_commands SET status = ?, error = ?, completed_at = ? WHERE id = ?",
        ("completed" if ok else "failed", error, db.iso(), command_id),
    )
    user_id = int(row["user_id"])
    if isinstance(data.get("status"), dict) and data["status"]:
        _apply_bot_status(user_id, data["status"])
    elif ok:
        derived = {"start": "running", "restart": "running", "stop": "offline"}.get(command["type"])
        if derived:
            db.execute(
                "UPDATE bot_configs SET bot_status = ?, bot_error = NULL, updated_at = ? WHERE user_id = ?",
                (derived, db.iso(), user_id),
            )
    else:
        db.execute(
            "UPDATE bot_configs SET bot_status = 'error', bot_error = ?, updated_at = ? WHERE user_id = ?",
            (error or "Perintah agent gagal.", db.iso(), user_id),
        )
        # Runner yang gagal di tengah instalasi mengirim payload deps akhir
        # lewat events; bila flush itu hilang, jangan biarkan panel terus
        # menampilkan 'installing' — turunkan menjadi interrupted.
        _mark_deps_interrupted(user_id, error or "Perintah bot gagal saat instalasi dependency masih berjalan.")
    return jsonify({"ok": True})


@bp.post("/api/agent3/deps/grace")
@limiter.limit("60 per minute")
def agent_deps_grace():
    """Perpanjangan terbatas masa sesi saat instalasi dependency masih berjalan.

    Dipanggil setup.ps1 (memakai token sesi yang sama) tepat sebelum sesi
    berakhir. Hanya diberikan bila panel sendiri melihat instalasi masih
    aktif dan baru saja melapor; total grace per instalasi dibatasi keras
    (_DEPS_GRACE_MAX_MINUTES). Ini memperpanjang expires_at sesi sehingga
    token agent, scheduler, dan loop setup.ps1 tetap konsisten — bukan
    memperpanjang diam-diam tanpa batas.
    """
    row = _agent_auth()
    if row is None:
        return jsonify({"ok": False, "error": "Token agent tidak valid."}), 401
    data = request.get_json(silent=True) or {}
    try:
        minutes = int(data.get("minutes") or 0)
    except (TypeError, ValueError):
        minutes = 0
    if minutes < 1 or minutes > _DEPS_GRACE_MAX_MINUTES:
        return jsonify({"ok": False, "error": "Menit grace tidak valid."}), 400
    user_id = int(row["user_id"])
    config = _ensure_bot_config(user_id)
    if "deps_status" not in config.keys() or config["deps_status"] not in _DEPS_ACTIVE_STATUSES:
        return jsonify({"ok": False, "error": "Tidak ada instalasi dependency yang berjalan."}), 409
    updated = db.parse_iso(config["deps_updated_at"]) if "deps_updated_at" in config.keys() else None
    if not updated or (db.utcnow() - updated).total_seconds() > _DEPS_STALE_SECONDS:
        return jsonify({"ok": False, "error": "Laporan progres instalasi sudah tidak segar."}), 409
    used = int(config["deps_grace_minutes"] or 0) if "deps_grace_minutes" in config.keys() else 0
    if used + minutes > _DEPS_GRACE_MAX_MINUTES:
        return jsonify({"ok": False, "error": "Batas grace instalasi sudah tercapai."}), 409
    from datetime import timedelta

    session = db.query_one("SELECT * FROM rdp_sessions WHERE id = ?", (int(row["session_id"]),))
    if session is None:
        return jsonify({"ok": False, "error": "Sesi tidak ditemukan."}), 404
    expires = db.parse_iso(session["expires_at"])
    if expires is None:
        return jsonify({"ok": False, "error": "Sesi tidak memiliki waktu kedaluwarsa."}), 409
    new_expires = expires + timedelta(minutes=minutes)
    db.execute(
        "UPDATE rdp_sessions SET expires_at = ? WHERE id = ?",
        (db.iso(new_expires), int(row["session_id"])),
    )
    db.execute(
        "UPDATE bot_configs SET deps_grace_minutes = ? WHERE user_id = ?",
        (used + minutes, user_id),
    )
    db.add_activity(
        user_id,
        f"Masa sesi diperpanjang {minutes} menit (grace instalasi dependency; total {used + minutes}/{_DEPS_GRACE_MAX_MINUTES} menit).",
        "info",
        "bot",
    )
    return jsonify(
        {
            "ok": True,
            "expires_at": db.iso(new_expires),
            "grace_used_minutes": used + minutes,
            "grace_max_minutes": _DEPS_GRACE_MAX_MINUTES,
        }
    )
