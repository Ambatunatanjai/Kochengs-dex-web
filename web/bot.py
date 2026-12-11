"""Bot Manager: file project bot + Kocheng Runner (agent di RDP).

Website tidak pernah mengeksekusi kode pengguna. File project disimpan
di ``persistent-data/kochengsdex-data/bot-project/`` pada repository
GitHub milik pengguna (dikelola via GitHub API), yang dipulihkan ke
``C:\\KochengsdexData\\bot-project`` di runner oleh mekanisme persistent
existing. Kocheng Runner (agent Python stdlib di runner) berkomunikasi
keluar (HTTPS polling) dengan token per sesi; hanya perintah allowlist
deploy/start/stop/restart yang diterima.
"""

from __future__ import annotations

import io
import re
import time
import zipfile
from functools import wraps
from pathlib import Path
from typing import Any, Callable

from flask import (
    Blueprint,
    Response,
    current_app,
    g,
    jsonify,
    render_template,
    request,
)

from . import agent_tokens, db, rdp, security
from .crypto import EncryptionError
from .extensions import limiter
from .github import GitHubError

bp = Blueprint("bot", __name__)

PROJECT_SUBDIR = "kochengsdex-data/bot-project"
BOT_STATUSES = {"offline", "starting", "running", "stopping", "restarting", "crashed", "error"}
COMMAND_TYPES = {"deploy", "start", "stop", "restart"}
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_project_cache: dict[int, tuple[float, int, int]] = {}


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
# Helper path & repository
# ---------------------------------------------------------------------------
def _cfg(name: str, default):
    return current_app.config.get(name, default)


def _project_prefix() -> str:
    base = str(_cfg("PERSISTENT_DIR", "persistent-data") or "persistent-data").strip("/")
    return f"{base}/{PROJECT_SUBDIR}"


def normalize_logical_path(raw: Any) -> str:
    """Normalisasi path logis di dalam project bot; tolak traversal."""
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


def _repo_path(logical: str) -> str:
    prefix = _project_prefix()
    return f"{prefix}/{logical}" if logical else prefix


def _logical_from_repo(path: str) -> str | None:
    prefix = _project_prefix() + "/"
    if not path.startswith(prefix):
        return None
    return path[len(prefix) :]


def _client_and_full_name(user_id: int):
    config = rdp.get_config(user_id)
    if config is None:
        raise rdp.ConfigError("Konfigurasi RDP belum dibuat. Simpan konfigurasi terlebih dahulu di Settings.")
    return rdp.client_for_user(user_id), f"{config['repo_owner']}/{config['repo_name']}", config


def _project_entries(client, full_name: str) -> list[dict[str, Any]]:
    blobs, _truncated = rdp._persistent_entries(client, full_name)
    prefix = _project_prefix() + "/"
    return [b for b in blobs if str(b.get("path", "")).startswith(prefix)]


def _children(client, full_name: str, logical: str) -> list[dict[str, Any]]:
    base = _repo_path(logical) + "/"
    dirs: set[str] = set()
    files: list[dict[str, Any]] = []
    for entry in _project_entries(client, full_name):
        path = str(entry.get("path", ""))
        if not path.startswith(base):
            continue
        rest = path[len(base) :]
        if not rest or rest == ".gitkeep":
            continue
        head, sep, _tail = rest.partition("/")
        if sep:
            dirs.add(head)
        else:
            try:
                size = int(entry.get("size") or 0)
            except (TypeError, ValueError):
                size = 0
            files.append(
                {
                    "name": head,
                    "path": f"{logical}/{head}" if logical else head,
                    "type": "file",
                    "size_bytes": size,
                    "is_zip": head.lower().endswith(".zip"),
                }
            )
    items = [
        {"name": d, "path": f"{logical}/{d}" if logical else d, "type": "dir", "size_bytes": None, "is_zip": False}
        for d in sorted(dirs)
    ]
    items.extend(sorted(files, key=lambda f: f["name"].lower()))
    return items


def _project_stats(user_id: int, client, full_name: str) -> tuple[int, int]:
    now = time.monotonic()
    cached = _project_cache.get(user_id)
    if cached and now - cached[0] < 30:
        return cached[1], cached[2]
    entries = _project_entries(client, full_name)
    total = 0
    count = 0
    for entry in entries:
        if str(entry.get("path", "")).endswith("/.gitkeep"):
            continue
        count += 1
        try:
            total += int(entry.get("size") or 0)
        except (TypeError, ValueError):
            pass
    _project_cache[user_id] = (now, count, total)
    return count, total


def _invalidate_project_cache(user_id: int) -> None:
    _project_cache.pop(user_id, None)


# ---------------------------------------------------------------------------
# Konfigurasi bot & status
# ---------------------------------------------------------------------------
def _ensure_bot_config(user_id: int):
    row = db.query_one("SELECT * FROM bot_configs WHERE user_id = ?", (user_id,))
    if row is None:
        now = db.iso()
        db.execute(
            "INSERT INTO bot_configs (user_id, created_at, updated_at) VALUES (?, ?, ?)",
            (user_id, now, now),
        )
        row = db.query_one("SELECT * FROM bot_configs WHERE user_id = ?", (user_id,))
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
    """Label status agent yang jujur: belum terpasang / online / terputus."""
    if agent is None:
        return "not_installed", "Kocheng Runner belum terpasang"
    if _agent_online(agent):
        return "online", "Kocheng Runner online"
    if not agent["last_seen_at"]:
        return "not_connected", "Kocheng Runner belum terhubung"
    return "disconnected", "Kocheng Runner terputus"


def _status_payload(user) -> dict[str, Any]:
    user_id = int(user["id"])
    config = _ensure_bot_config(user_id)
    session = _active_session(user_id)
    latest = rdp.latest_session_row(user_id)
    agent = agent_tokens.token_for_session(int(session["id"])) if session else None
    agent_state, agent_state_label = _agent_state(agent)
    started_at = config["bot_started_at"]
    started_dt = db.parse_iso(started_at)
    uptime = None
    if config["bot_status"] == "running" and started_dt:
        uptime = max(0, int((db.utcnow() - started_dt).total_seconds()))
    file_count, total_bytes = 0, 0
    configured = rdp.get_config(user_id) is not None
    if configured:
        try:
            client, full_name, _c = _client_and_full_name(user_id)
            file_count, total_bytes = _project_stats(user_id, client, full_name)
        except Exception:
            file_count, total_bytes = 0, 0
    commands = db.query_all(
        "SELECT id, type, status, error, created_at, completed_at FROM bot_commands WHERE user_id = ? ORDER BY id DESC LIMIT 10",
        (user_id,),
    )
    persistent = rdp.persistent_payload(user_id)
    return {
        "ok": True,
        "configured": configured,
        "runtime": config["runtime"],
        "entry_point": config["entry_point"],
        "auto_start": bool(config["auto_start"]),
        "bot": {
            "status": config["bot_status"],
            "pid": config["bot_pid"],
            "started_at": started_at,
            "uptime_seconds": uptime,
            "exit_code": config["bot_exit_code"],
            "error": config["bot_error"],
            "cpu_percent": config["bot_cpu_percent"],
            "mem_mb": config["bot_mem_mb"],
        },
        "agent": {
            "online": _agent_online(agent),
            "state": agent_state,
            "state_label": agent_state_label,
            "last_seen_at": agent["last_seen_at"] if agent else None,
            "hostname": agent["hostname"] if agent else None,
            "version": agent["agent_version"] if agent else None,
        },
        "session": {
            "active": bool(session),
            "id": int(session["id"]) if session else None,
            "connection_mode": rdp.gateway.normalize_mode(rdp._col(latest, "connection_mode", "tailscale"), "tailscale")
            if latest
            else None,
            "status_label": rdp._status_label(session, True) if session else None,
        },
        "persistent_enabled": bool(persistent["enabled"]),
        "project": {"file_count": file_count, "total_bytes": total_bytes},
        "commands": [dict(c) for c in commands],
    }


@bp.get("/bot")
@security.login_required
def bot_page():
    return render_template("bot.html", status=_status_payload(g.user), active_page="bot")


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
    db.execute(
        "UPDATE bot_configs SET runtime = ?, entry_point = ?, auto_start = ?, updated_at = ? WHERE user_id = ?",
        (runtime, entry, 1 if auto_start else 0, db.iso(), user_id),
    )
    security.audit("bot_config_saved", f"runtime={runtime} entry={entry or '-'} auto_start={auto_start}")
    return jsonify({"ok": True, "message": "Konfigurasi bot disimpan.", **_status_payload(g.user)})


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
    if session is None:
        raise rdp.ConfigError("RDP belum aktif. Jalankan RDP terlebih dahulu dari halaman Kontrol RDP.")
    agent = agent_tokens.token_for_session(int(session["id"]))
    if agent is None or agent["status"] != "active":
        raise rdp.ConfigError("Kocheng Runner belum terhubung pada sesi ini. Tunggu agent online lalu coba lagi.")
    if not _agent_online(agent, within_seconds=90):
        raise rdp.ConfigError(
            "Kocheng Runner sedang offline (heartbeat terakhir sudah lama). Periksa sesi RDP lalu coba lagi."
        )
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
    if ctype in {"start", "restart"}:
        _ensure_bot_config(user_id)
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
    rows = db.query_all(
        "SELECT id, ts, stream, line, created_at FROM bot_logs WHERE user_id = ? AND id > ? ORDER BY id ASC LIMIT ?",
        (user_id, since_id, limit),
    )
    latest = db.query_one("SELECT COALESCE(MAX(id), 0) AS m FROM bot_logs WHERE user_id = ?", (user_id,))
    return jsonify({"ok": True, "lines": [dict(r) for r in rows], "latest_id": int(latest["m"])})


# ---------------------------------------------------------------------------
# File Manager (repository GitHub pengguna, di bawah bot-project/)
# ---------------------------------------------------------------------------
@bp.get("/api/bot/files")
@security.login_required
@limiter.limit("120 per minute")
@api_errors
def api_bot_files():
    logical = normalize_logical_path(request.args.get("path", ""))
    client, full_name, _c = _client_and_full_name(int(g.user["id"]))
    return jsonify({"ok": True, "path": logical, "items": _children(client, full_name, logical)})


def _upload_limit() -> int:
    return int(_cfg("BOT_UPLOAD_MAX_BYTES", 50 * 1024 * 1024) or 50 * 1024 * 1024)


@bp.post("/api/bot/files/upload")
@security.login_required
@limiter.limit("20 per minute")
@api_errors
def api_bot_upload():
    user_id = int(g.user["id"])
    # Guard eksplisit sebelum membaca file: di atas batas konfigurasi
    # balas JSON yang jelas (bukan halaman error generik reverse proxy).
    content_length = request.content_length or 0
    if content_length > _upload_limit() + 2 * 1024 * 1024:
        return jsonify(
            {
                "ok": False,
                "error": f"Ukuran upload melebihi batas ({_upload_limit() // (1024 * 1024)} MB per file). Kecilkan arsip atau unggah beberapa file terpisah.",
            }
        ), 413
    logical_dir = normalize_logical_path(request.form.get("path", ""))
    files = request.files.getlist("files") or request.files.getlist("file")
    if not files:
        raise rdp.ConfigError("Tidak ada file yang diunggah.")
    client, full_name, _c = _client_and_full_name(user_id)
    entries = _project_entries(client, full_name)
    max_files = int(_cfg("BOT_MAX_PROJECT_FILES", 2000) or 2000)
    if len(entries) + len(files) > max_files:
        raise rdp.ConfigError(f"Jumlah file project melebihi batas ({max_files}).")
    payload: dict[str, bytes] = {}
    uploaded: list[dict[str, Any]] = []
    for storage in files:
        name = Path(storage.filename or "").name.strip()
        if not name or name in {".", ".."}:
            raise rdp.ConfigError("Nama file tidak valid.")
        data = storage.read()
        if len(data) > _upload_limit():
            raise rdp.ConfigError(f"File {name} melebihi batas upload ({_upload_limit() // (1024 * 1024)} MB).")
        logical = f"{logical_dir}/{name}" if logical_dir else name
        payload[_repo_path(logical)] = data
        uploaded.append({"name": name, "path": logical, "size_bytes": len(data)})
    client.upload_files(full_name, payload, "Kochengsdex Bot Manager: upload file project")
    _invalidate_project_cache(user_id)
    db.add_activity(user_id, f"{len(uploaded)} file diunggah ke project bot.", "success", "bot")
    security.audit("bot_files_uploaded", f"count={len(uploaded)} dir={logical_dir or '.'}")
    return jsonify({"ok": True, "uploaded": uploaded, "message": f"{len(uploaded)} file berhasil diunggah."})


@bp.post("/api/bot/files/extract")
@security.login_required
@limiter.limit("10 per minute")
@api_errors
def api_bot_extract():
    user_id = int(g.user["id"])
    data = request.get_json(silent=True) or {}
    logical_zip = normalize_logical_path(data.get("path", ""))
    if not logical_zip.lower().endswith(".zip"):
        raise rdp.ConfigError("Hanya file .zip yang dapat diekstrak.")
    client, full_name, _c = _client_and_full_name(user_id)
    raw = client.get_file_bytes(full_name, _repo_path(logical_zip))
    if raw is None:
        raise rdp.ConfigError("File ZIP tidak ditemukan di project.")
    max_bytes = int(_cfg("BOT_MAX_EXTRACT_BYTES", 200 * 1024 * 1024) or 200 * 1024 * 1024)
    max_files = int(_cfg("BOT_MAX_PROJECT_FILES", 2000) or 2000)
    dest_dir = logical_zip.rsplit("/", 1)[0] if "/" in logical_zip else ""
    payload: dict[str, bytes] = {}
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            infos = [i for i in archive.infolist() if not i.is_dir()]
            if len(infos) > max_files:
                raise rdp.ConfigError(f"ZIP berisi terlalu banyak file (maks {max_files}).")
            for info in infos:
                arc = info.filename.replace("\\", "/")
                if arc.startswith("/") or _DRIVE_RE.search(arc) or ".." in arc.split("/"):
                    raise rdp.ConfigError(f"ZIP berisi path tidak aman: {info.filename}")
                arc = normalize_logical_path(arc)
                if not arc:
                    continue
                if info.file_size > _upload_limit():
                    raise rdp.ConfigError(f"File {arc} di dalam ZIP melebihi batas ukuran per file.")
                total += info.file_size
                if total > max_bytes:
                    raise rdp.ConfigError("Ukuran hasil ekstraksi melebihi batas yang diizinkan.")
                target = f"{dest_dir}/{arc}" if dest_dir else arc
                payload[_repo_path(target)] = archive.read(info.filename)
    except zipfile.BadZipFile as exc:
        raise rdp.ConfigError("File bukan arsip ZIP yang valid.") from exc
    if not payload:
        raise rdp.ConfigError("ZIP kosong; tidak ada file yang diekstrak.")
    client.upload_files(full_name, payload, f"Kochengsdex Bot Manager: extract {logical_zip}")
    _invalidate_project_cache(user_id)
    db.add_activity(user_id, f"{logical_zip} diekstrak ({len(payload)} file).", "success", "bot")
    security.audit("bot_zip_extracted", f"name={logical_zip} files={len(payload)}")
    return jsonify({"ok": True, "extracted": len(payload), "message": f"{len(payload)} file berhasil diekstrak."})


@bp.get("/api/bot/files/download")
@security.login_required
@limiter.limit("30 per minute")
@api_errors
def api_bot_download():
    user_id = int(g.user["id"])
    logical = normalize_logical_path(request.args.get("path", ""))
    if not logical:
        raise rdp.ConfigError("Pilih file atau folder terlebih dahulu.")
    client, full_name, _c = _client_and_full_name(user_id)
    entries = _project_entries(client, full_name)
    repo = _repo_path(logical)
    by_path = {str(e.get("path")): e for e in entries}
    if repo in by_path:
        data = client.get_file_bytes(full_name, repo)
        if data is None:
            raise rdp.ConfigError("File tidak dapat dibaca dari repository.")
        return Response(
            data,
            mimetype="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="{Path(logical).name}"'},
        )
    folder_entries = [e for e in entries if str(e.get("path", "")).startswith(repo + "/")]
    if not folder_entries:
        raise rdp.ConfigError("File atau folder tidak ditemukan di project.")
    max_bytes = int(_cfg("BOT_MAX_DOWNLOAD_BYTES", 100 * 1024 * 1024) or 100 * 1024 * 1024)
    total_size = sum(int(e.get("size") or 0) for e in folder_entries)
    if total_size > max_bytes:
        raise rdp.ConfigError("Ukuran folder melebihi batas download ZIP.")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for entry in folder_entries:
            path = str(entry.get("path"))
            data = client.get_file_bytes(full_name, path)
            if data is None:
                continue
            archive.writestr(path[len(repo) + 1 :], data)
    return Response(
        buffer.getvalue(),
        mimetype="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{Path(logical).name}.zip"'},
    )


@bp.post("/api/bot/files/action")
@security.login_required
@limiter.limit("30 per minute")
@api_errors
def api_bot_file_action():
    user_id = int(g.user["id"])
    data = request.get_json(silent=True) or {}
    action = str(data.get("action") or "").strip().lower()
    logical = normalize_logical_path(data.get("path", ""))
    client, full_name, _c = _client_and_full_name(user_id)
    entries = _project_entries(client, full_name)
    by_path = {str(e.get("path")): e for e in entries}
    if action == "mkdir":
        if not logical:
            raise rdp.ConfigError("Nama folder wajib diisi.")
        if _repo_path(logical) in by_path or any(
            str(e.get("path", "")).startswith(_repo_path(logical) + "/") for e in entries
        ):
            raise rdp.ConfigError("Folder dengan nama tersebut sudah ada.")
        client.upload_files(full_name, {_repo_path(logical) + "/.gitkeep": b""}, "Kochengsdex Bot Manager: buat folder")
        message = f"Folder {logical} dibuat."
    elif action == "delete":
        if not logical:
            raise rdp.ConfigError("Tidak ada yang dihapus.")
        targets = [
            e
            for e in entries
            if str(e.get("path")) == _repo_path(logical) or str(e.get("path", "")).startswith(_repo_path(logical) + "/")
        ]
        if not targets:
            raise rdp.ConfigError("File atau folder tidak ditemukan di project.")
        for entry in targets:
            client.delete_file(
                full_name, str(entry.get("path")), str(entry.get("sha", "")), "Kochengsdex Bot Manager: hapus file"
            )
        message = f"{logical} dihapus."
    elif action == "rename":
        new_name_raw = normalize_logical_path(data.get("new_name", ""))
        if not logical or not new_name_raw or "/" in new_name_raw:
            raise rdp.ConfigError("Nama baru harus satu nama file/folder tanpa garis miring.")
        parent = logical.rsplit("/", 1)[0] if "/" in logical else ""
        target_logical = f"{parent}/{new_name_raw}" if parent else new_name_raw
        if target_logical == logical:
            raise rdp.ConfigError("Nama baru sama dengan nama lama.")
        if _repo_path(target_logical) in by_path or any(
            str(e.get("path", "")).startswith(_repo_path(target_logical) + "/") for e in entries
        ):
            raise rdp.ConfigError("Nama tujuan sudah digunakan.")
        if _repo_path(logical) in by_path:
            content = client.get_file_bytes(full_name, _repo_path(logical))
            if content is None:
                raise rdp.ConfigError("File tidak dapat dibaca untuk diganti nama.")
            client.upload_files(
                full_name, {_repo_path(target_logical): content}, "Kochengsdex Bot Manager: rename file"
            )
            client.delete_file(
                full_name,
                _repo_path(logical),
                str(by_path[_repo_path(logical)].get("sha", "")),
                "Kochengsdex Bot Manager: rename file",
            )
        else:
            folder_entries = [e for e in entries if str(e.get("path", "")).startswith(_repo_path(logical) + "/")]
            if not folder_entries:
                raise rdp.ConfigError("File atau folder tidak ditemukan di project.")
            payload: dict[str, bytes] = {}
            for entry in folder_entries:
                content = client.get_file_bytes(full_name, str(entry.get("path")))
                if content is None:
                    continue
                suffix = str(entry.get("path"))[len(_repo_path(logical)) :]
                payload[_repo_path(target_logical) + suffix] = content
            client.upload_files(full_name, payload, "Kochengsdex Bot Manager: rename folder")
            for entry in folder_entries:
                client.delete_file(
                    full_name,
                    str(entry.get("path")),
                    str(entry.get("sha", "")),
                    "Kochengsdex Bot Manager: rename folder",
                )
        message = f"{logical} diganti nama menjadi {target_logical}."
    else:
        raise rdp.ConfigError("Aksi file tidak valid.")
    _invalidate_project_cache(user_id)
    db.add_activity(user_id, message, "info", "bot")
    security.audit("bot_file_action", f"action={action} path={logical}")
    return jsonify({"ok": True, "message": message})


# ---------------------------------------------------------------------------
# Kocheng Runner agent API (token per sesi, tanpa login cookie)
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
    return row


def _agent_config_payload(user_id: int) -> dict[str, Any]:
    config = _ensure_bot_config(user_id)
    return {
        "runtime": config["runtime"],
        "entry_point": config["entry_point"],
        "auto_start": bool(config["auto_start"]),
        "project_subdir": PROJECT_SUBDIR,
    }


@bp.post("/api/agent3/register")
@limiter.limit("120 per minute")
def agent_register():
    row = _agent_auth()
    if row is None:
        return jsonify({"ok": False, "error": "Token agent tidak valid."}), 401
    data = request.get_json(silent=True) or {}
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
    return jsonify(
        {
            "ok": True,
            "commands": delivered,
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
    for key, column in (("cpu_percent", "bot_cpu_percent"), ("mem_mb", "bot_mem_mb")):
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
        if stream not in {"stdout", "stderr", "system"}:
            stream = "stdout"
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
    return jsonify({"ok": True})
