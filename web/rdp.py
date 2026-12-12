"""Orkestrasi RDP: konfigurasi, provisioning repository, workflow, monitoring."""

from __future__ import annotations

import io
import json
import re
import sqlite3
import threading
import time
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from typing import Any

from flask import current_app

from . import agent_tokens, db, gateway
from .crypto import EncryptionError, decrypt_text, encrypt_text, generate_password
from .github import GitHubClient, GitHubError
from .tailscale import validate_auth_key

REPO_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$")
RDP_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$")
WINDOWS_RESERVED_NAMES = {
    "administrator",
    "admin",
    "guest",
    "defaultaccount",
    "defaultuser",
    "wdagutilityaccount",
    "system",
    "local service",
    "network service",
    "trustedinstaller",
}
SENSITIVE_PATTERNS = (
    re.compile(r"tskey-[A-Za-z0-9-]+"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{16,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{16,}"),
)

ACTIVE_RUN_STATUSES = {"queued", "requested", "pending", "in_progress", "waiting"}
FINISHED_STATUSES = {"completed"}
PROVISIONING_STATUS = "provisioning"

# Preset durasi sesi yang dipilih sebelum RUN. Nilai dari klien SELALU
# divalidasi ulang terhadap daftar ini di backend (validate_start_selection);
# durasi yang terpilih disimpan pada baris sesi bersama started_at/expires_at
# versi server, sehingga tidak bergantung pada jam browser dan tidak reset
# saat halaman dimuat ulang.
ALLOWED_SESSION_MINUTES = (10, 20, 60, 120, 180, 240, 300, 360)
AUTO_RUN_DURATION_MINUTES = 360
EXPIRED_STATUS = "expired"
# Status auto-run pada baris sesi:
#   disabled   - auto-run mati untuk sesi ini
#   armed      - aktif, menunggu sesi kedaluwarsa
#   pending    - sesi sudah kedaluwarsa, restart dijadwalkan (auto_run_next_at)
#   restarting - satu worker sedang mengklaim proses restart (lock atomik DB)
#   failed     - restart gagal permanen (batas retry / batas rantai / akun)
#   completed  - rantai diserahkan ke sesi baru
AUTO_RUN_STATES = {"disabled", "armed", "pending", "restarting", "failed", "completed"}


def _col(row, name: str, default=None):
    """Ambil kolom dari sqlite3.Row secara aman (kolom migrasi baru)."""
    if row is None:
        return default
    try:
        keys = row.keys()
    except Exception:
        return default
    return row[name] if name in keys else default


def _cfg(name: str, default):
    try:
        return current_app.config.get(name, default)
    except Exception:
        return default


def duration_label(minutes: int | None) -> str:
    if not minutes:
        return "—"
    minutes = int(minutes)
    if minutes % 60 == 0:
        hours = minutes // 60
        return f"{hours} jam"
    return f"{minutes} menit"


def _connection_mode_options() -> list[dict[str, Any]]:
    """Opsi metode koneksi untuk UI. Tailscale selalu pertama (Recommended)."""
    return [
        {
            "value": gateway.MODE_TAILSCALE,
            "label": "Tailscale",
            "badge": "Recommended",
            "description": "Koneksi privat melalui tailnet Tailscale Anda (paling aman).",
        },
        {
            "value": gateway.MODE_GATEWAY,
            "label": "Public VPS Gateway",
            "badge": "No Tailscale",
            "description": "Koneksi melalui IP publik VPS gateway — tanpa aplikasi Tailscale.",
            "configured": gateway.is_configured(),
        },
    ]


def allowed_durations_payload() -> list[dict[str, Any]]:
    allowed = _cfg("ALLOWED_SESSION_MINUTES", ALLOWED_SESSION_MINUTES) or ALLOWED_SESSION_MINUTES
    return [{"minutes": int(m), "label": duration_label(int(m))} for m in allowed]


def default_duration_minutes(user_id: int) -> int:
    """Preset awal untuk pemilih durasi dashboard.

    Memakai durasi dari Settings bila termasuk preset; nilai lama di luar
    preset (mis. 350) dibulatkan ke preset terdekat yang lebih besar agar
    perilaku sesi tidak menyusut diam-diam.
    """
    allowed = [int(m) for m in (_cfg("ALLOWED_SESSION_MINUTES", ALLOWED_SESSION_MINUTES) or ALLOWED_SESSION_MINUTES)]
    config = get_config(user_id)
    configured = int(_col(config, "session_minutes", 0) or 0)
    if configured in allowed:
        return configured
    for candidate in sorted(allowed):
        if candidate >= configured:
            return candidate
    return allowed[-1] if allowed else AUTO_RUN_DURATION_MINUTES


class _AutoRunFatal(RuntimeError):
    """Kegagalan auto-run yang tidak boleh di-retry (banned, batas rantai)."""


PHASE_ORDER = [
    "validating",
    "preparing_repository",
    "configuring_secrets",
    "dispatching",
    "workflow_queued",
    "workflow_running",
    "windows_installing",
    "configuring_rdp",
    "connecting_tailscale",
    "connecting_gateway",
    "ready",
    "finished",
]

_worker_lock = threading.Lock()
_active_workers: set[int] = set()
_refresh_lock = threading.Lock()
_repo_cache: dict[int, tuple[float, dict[str, Any]]] = {}
_log_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_log_cache_lock = threading.Lock()
# Terakhir kali metrics.json runner dibaca per pengguna (monotonic): throttle
# pembacaan tambahan agar polling status tidak membebani GitHub API.
_metrics_last_check: dict[int, float] = {}


class ConfigError(RuntimeError):
    """Konfigurasi pengguna belum lengkap atau tidak valid."""


class ActiveSessionError(RuntimeError):
    """Masih ada sesi RDP aktif untuk pengguna."""


class SessionNotFoundError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Kredensial
# ---------------------------------------------------------------------------
def _credential_row(user_id: int, kind: str):
    return db.query_one("SELECT * FROM credentials WHERE user_id = ? AND kind = ?", (user_id, kind))


def _credential_metadata(row) -> dict[str, Any]:
    if not row:
        return {}
    try:
        return json.loads(row["metadata"] or "{}")
    except (ValueError, TypeError):
        return {}


def credential_status(user_id: int) -> dict[str, Any]:
    oauth = _credential_row(user_id, "github_oauth")
    pat = _credential_row(user_id, "github_pat")
    tailscale = _credential_row(user_id, "tailscale")
    oauth_meta = _credential_metadata(oauth)
    pat_meta = _credential_metadata(pat)
    return {
        "oauth_linked": oauth is not None,
        "oauth_login": oauth_meta.get("login"),
        "oauth_scopes": oauth_meta.get("scopes", ""),
        "pat_saved": pat is not None,
        "pat_login": pat_meta.get("login"),
        "pat_scopes": pat_meta.get("scopes", ""),
        "pat_validated_at": pat["validated_at"] if pat else None,
        "tailscale_saved": tailscale is not None,
        "tailscale_validated_at": tailscale["validated_at"] if tailscale else None,
        "github_source": "pat" if pat else ("oauth" if oauth else None),
        "github_configured": bool(pat or oauth),
    }


def _decryptable(ciphertext: str | None) -> bool:
    """True bila ciphertext dapat dibuka dengan ENCRYPTION_KEY saat ini.

    Dipakai pemeriksaan kelengkapan: kredensial yang tersimpan tetapi tidak
    dapat didekripsi (mis. ENCRYPTION_KEY berubah) harus dilaporkan jujur
    sebagai item yang perlu disimpan ulang, bukan diam-diam dianggap ada
    lalu gagal samar saat START/provisioning.
    """
    if not ciphertext:
        return False
    try:
        decrypt_text(ciphertext)
        return True
    except EncryptionError:
        return False


def missing_configuration(user_id: int, connection_mode: str | None = None) -> list[dict[str, Any]]:
    """Daftar konfigurasi yang benar-benar belum tersedia untuk START.

    Setiap item diambil dari sumber datanya sendiri (baris kredensial /
    baris konfigurasi milik pengguna ini), lengkap dengan label spesifik
    dan tautan menuju bagian Settings yang relevan. Daftar kosong berarti
    konfigurasi lengkap dan START boleh dijalankan.
    """
    missing: list[dict[str, Any]] = []

    github_row = _credential_row(user_id, "github_pat") or _credential_row(user_id, "github_oauth")
    if github_row is None:
        missing.append(
            {
                "key": "github",
                "label": "Koneksi GitHub (login OAuth atau personal access token)",
                "href": "#github",
            }
        )
    elif not _decryptable(github_row["ciphertext"]):
        missing.append(
            {
                "key": "github",
                "label": "Koneksi GitHub (token tersimpan tidak dapat dibuka — login ulang atau simpan PAT baru)",
                "href": "#github",
            }
        )
    # Mode koneksi efektif: argumen eksplisit menang, lalu preferensi
    # tersimpan, lalu default lama (tailscale) agar pengguna lama tidak
    # berubah perilaku. Auth key Tailscale hanya wajib untuk mode
    # tailscale; mode gateway memakai FRPS pada VPS publik.
    config = get_config(user_id)
    effective_mode = gateway.normalize_mode(connection_mode)
    if connection_mode is None and config is not None:
        effective_mode = gateway.normalize_mode(_col(config, "preferred_connection_mode", "tailscale"), "tailscale")
    if effective_mode == gateway.MODE_GATEWAY and not gateway.is_configured():
        missing.append(
            {
                "key": "gateway",
                "label": "Public VPS Gateway belum dikonfigurasi administrator",
                "href": "#connection-mode",
            }
        )
    tailscale_row = _credential_row(user_id, "tailscale")
    if effective_mode != gateway.MODE_GATEWAY:
        if tailscale_row is None:
            missing.append(
                {
                    "key": "tailscale",
                    "label": "Tailscale auth key",
                    "href": "#tailscale",
                }
            )
        elif not _decryptable(tailscale_row["ciphertext"]):
            missing.append(
                {
                    "key": "tailscale",
                    "label": "Tailscale auth key (tersimpan tetapi tidak dapat dibuka — simpan ulang key)",
                    "href": "#tailscale",
                }
            )

    if config is None:
        missing.append(
            {
                "key": "repo_name",
                "label": "Nama repository & visibilitas (belum disimpan)",
                "href": "#repository",
            }
        )
        missing.append(
            {
                "key": "rdp_username",
                "label": "Username, password & durasi sesi RDP (belum disimpan)",
                "href": "#rdp",
            }
        )
        return missing

    if not (config["repo_name"] or "").strip():
        missing.append({"key": "repo_name", "label": "Nama repository", "href": "#repository"})
    if not (config["rdp_username"] or "").strip():
        missing.append({"key": "rdp_username", "label": "Username RDP", "href": "#rdp"})
    if not (config["password_ciphertext"] or "").strip():
        missing.append({"key": "rdp_password", "label": "Password RDP", "href": "#rdp"})
    elif not _decryptable(config["password_ciphertext"]):
        missing.append(
            {
                "key": "rdp_password",
                "label": "Password RDP (tersimpan tetapi tidak dapat dibuka — atur ulang di Settings)",
                "href": "#rdp",
            }
        )
    if not config["session_minutes"]:
        missing.append({"key": "session_minutes", "label": "Durasi sesi RDP", "href": "#rdp"})
    return missing


def resolve_github_token(user_id: int) -> tuple[str, str]:
    pat = _credential_row(user_id, "github_pat")
    if pat:
        return decrypt_text(pat["ciphertext"]), "pat"
    oauth = _credential_row(user_id, "github_oauth")
    if oauth:
        return decrypt_text(oauth["ciphertext"]), "oauth"
    raise ConfigError("Token GitHub belum tersedia. Login ulang dengan GitHub atau simpan personal access token.")


def client_for_user(user_id: int, timeout: int | None = None) -> GitHubClient:
    token, _source = resolve_github_token(user_id)
    kwargs: dict[str, Any] = {}
    if timeout is not None:
        kwargs["timeout"] = timeout
    return GitHubClient(token, api_url=current_app.config["GITHUB_API_URL"], **kwargs)


def _save_credential(
    user_id: int,
    kind: str,
    value: str,
    metadata: dict[str, Any] | None = None,
) -> None:
    now = db.iso()
    db.execute(
        "INSERT INTO credentials (user_id, kind, ciphertext, metadata, validated_at, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(user_id, kind) DO UPDATE SET ciphertext = excluded.ciphertext, "
        "metadata = excluded.metadata, validated_at = excluded.validated_at, updated_at = excluded.updated_at",
        (
            user_id,
            kind,
            encrypt_text(value),
            json.dumps(metadata or {}),
            now,
            now,
            now,
        ),
    )


# ---------------------------------------------------------------------------
# Konfigurasi
# ---------------------------------------------------------------------------
def get_config(user_id: int):
    return db.query_one("SELECT * FROM rdp_configs WHERE user_id = ?", (user_id,))


def _truthy(value: Any) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "on", "yes", "checked"}


def validate_repo_name(name: str) -> str:
    name = (name or "").strip()
    if not name:
        raise ConfigError("Nama repository wajib diisi.")
    if len(name) > 100:
        raise ConfigError("Nama repository maksimal 100 karakter.")
    if not REPO_NAME_RE.match(name):
        raise ConfigError(
            "Nama repository hanya boleh berisi huruf, angka, titik, garis bawah, "
            "dan tanda hubung, serta diawali dan diakhiri huruf/angka."
        )
    if name.endswith(".git"):
        raise ConfigError("Nama repository tidak boleh diakhiri '.git'.")
    if name in {".", ".."}:
        raise ConfigError("Nama repository tidak valid.")
    return name


def validate_rdp_username(username: str) -> str:
    username = (username or "").strip()
    if not username:
        raise ConfigError("Username RDP wajib diisi.")
    if not RDP_USER_RE.match(username):
        raise ConfigError(
            "Username RDP 1-20 karakter, hanya huruf, angka, titik, garis bawah, "
            "dan tanda hubung, serta diawali huruf/angka."
        )
    if username.lower() in WINDOWS_RESERVED_NAMES:
        raise ConfigError(f"Username '{username}' adalah nama akun Windows yang dicadangkan.")
    return username


def validate_rdp_password(password: str) -> str:
    if len(password) < 12:
        raise ConfigError("Password RDP minimal 12 karakter.")
    if len(password) > 64:
        raise ConfigError("Password RDP maksimal 64 karakter.")
    if any(char in password for char in "\r\n\0"):
        raise ConfigError("Password RDP tidak boleh mengandung baris baru.")
    return password


def _session_is_active(row) -> bool:
    if row is None:
        return False
    if row["status"] in {PROVISIONING_STATUS, "cancelling"}:
        return True
    if row["status"] in ACTIVE_RUN_STATUSES:
        expires = db.parse_iso(row["expires_at"])
        if expires and expires <= db.utcnow():
            return False
        return True
    return False


def _active_session_for(user_id: int):
    row = db.query_one(
        "SELECT * FROM rdp_sessions WHERE user_id = ? ORDER BY id DESC LIMIT 1",
        (user_id,),
    )
    if row is None:
        return None
    if _session_is_active(row):
        return row
    return None


def save_configuration(user, data) -> dict[str, Any]:
    user_id = int(user["id"])
    login = user["login"]
    existing = get_config(user_id)

    repo_name = validate_repo_name(data.get("repo_name", ""))
    visibility = (data.get("repo_visibility") or "private").strip().lower()
    if visibility not in {"private", "public"}:
        raise ConfigError("Visibilitas repository harus private atau public.")
    rdp_username = validate_rdp_username(data.get("rdp_username", ""))
    if existing and existing["rdp_username"] and existing["rdp_username"] != rdp_username:
        active = _active_session_for(user_id)
        if active:
            raise ConfigError("Hentikan sesi RDP aktif sebelum mengganti username RDP.")
    if existing and repo_name != existing["repo_name"]:
        active = _active_session_for(user_id)
        if active:
            raise ConfigError("Hentikan sesi RDP aktif sebelum mengganti nama repository.")

    try:
        minutes = int(data.get("session_minutes") or 0)
    except (TypeError, ValueError) as exc:
        raise ConfigError("Durasi sesi harus berupa angka.") from exc
    if minutes < current_app.config["MIN_SESSION_MINUTES"] or minutes > current_app.config["MAX_SESSION_MINUTES"]:
        raise ConfigError(
            f"Durasi sesi harus antara {current_app.config['MIN_SESSION_MINUTES']} "
            f"dan {current_app.config['MAX_SESSION_MINUTES']} menit."
        )

    # Metode koneksi pilihan pengguna. Tanpa nilai eksplisit, preferensi
    # tersimpan lama dipakai; pengguna baru/lama tanpa preferensi selalu
    # mulai dari Tailscale (Recommended, perilaku lama dipertahankan).
    raw_mode = data.get("connection_mode", data.get("mode"))
    if raw_mode is not None and str(raw_mode).strip() != "":
        effective_mode = gateway.normalize_mode(raw_mode, None)
        if effective_mode is None:
            raise ConfigError("Metode koneksi tidak valid. Pilihan: Tailscale atau Public VPS Gateway.")
    elif existing is not None:
        effective_mode = gateway.normalize_mode(_col(existing, "preferred_connection_mode", "tailscale"), "tailscale")
    else:
        effective_mode = gateway.MODE_TAILSCALE
    if effective_mode == gateway.MODE_GATEWAY:
        try:
            gateway.require_configured()
        except gateway.GatewayError as exc:
            raise ConfigError(str(exc)) from exc

    github_token = (data.get("github_token") or "").strip()
    tailscale_key = (data.get("tailscale_auth_key") or "").strip()
    requested_password = data.get("rdp_password") or ""
    generate = _truthy(data.get("generate_password"))

    # Semua validasi dijalankan SEBELUM kredensial/config ditulis, supaya
    # kegagalan satu item tidak meninggalkan penyimpanan setengah jadi
    # (mis. PAT tersimpan tetapi baris konfigurasi tidak pernah dibuat).
    github_info: dict[str, Any] | None = None
    if github_token:
        try:
            github_info = GitHubClient(github_token, api_url=current_app.config["GITHUB_API_URL"]).check_token()
        except GitHubError as exc:
            raise ConfigError(f"Token GitHub tidak dapat digunakan: {exc}") from exc
        if str(github_info.get("login", "")).lower() != str(login).lower():
            raise ConfigError(
                "Token GitHub tersebut milik akun lain. Gunakan token dari akun GitHub "
                "yang sedang login agar repository tetap terisolasi."
            )
        scopes = [scope.strip() for scope in (github_info.get("scopes") or "").split(",") if scope.strip()]
        if scopes:
            missing_scopes = [scope for scope in ("repo", "workflow") if scope not in scopes]
            if missing_scopes:
                raise ConfigError(
                    "Token GitHub kurang izin: " + ", ".join(missing_scopes) + ". "
                    "Buat classic PAT dengan scope 'repo' dan 'workflow'."
                )
    elif _credential_row(user_id, "github_pat") is None and _credential_row(user_id, "github_oauth") is None:
        raise ConfigError("Koneksi GitHub belum tersedia. Login ulang dengan GitHub atau simpan personal access token.")

    if tailscale_key:
        # Validasi format saja untuk penyimpanan. Keterjangkauan server
        # Tailscale bersifat informatif: kegagalan jaringan dari VPS tidak
        # boleh menggagalkan penyimpanan kunci yang formatnya valid.
        result = validate_auth_key(tailscale_key, check_network=False)
        if not result["valid"]:
            details = " ".join(item["message"] for item in result["checks"] if not item["ok"])
            raise ConfigError((result["message"] + " " + details).strip())
    elif effective_mode != gateway.MODE_GATEWAY and not _credential_row(user_id, "tailscale"):
        raise ConfigError("Tailscale auth key wajib diisi untuk metode Tailscale.")

    if requested_password:
        validate_rdp_password(requested_password)
        ciphertext = encrypt_text(requested_password)
        generated = 0
    elif generate or existing is None:
        generated_password = generate_password(20)
        ciphertext = encrypt_text(generated_password)
        generated = 1
    else:
        ciphertext = existing["password_ciphertext"]
        generated = int(existing["password_generated"])

    if existing and existing["password_ciphertext"] != ciphertext:
        active = _active_session_for(user_id)
        if active:
            raise ConfigError(
                "Hentikan sesi RDP aktif sebelum mengganti password. Password baru akan dipakai pada sesi berikutnya."
            )

    setup_state = existing["setup_state"] if existing else "pending"
    repo_url = existing["repo_url"] if existing else None
    if not existing or repo_name != existing["repo_name"] or visibility != existing["repo_visibility"]:
        setup_state = "pending"
        if not existing or repo_name != existing["repo_name"]:
            repo_url = None

    # Validasi lulus semua: sekarang simpan kredensial baru (bila ada),
    # lalu baris konfigurasi.
    if github_info is not None:
        _save_credential(
            user_id,
            "github_pat",
            github_token,
            {"login": github_info.get("login"), "scopes": github_info.get("scopes", ""), "source": "pat"},
        )
    if tailscale_key:
        _save_credential(user_id, "tailscale", tailscale_key, {"source": "authkey"})

    now = db.iso()
    if existing:
        db.execute(
            "UPDATE rdp_configs SET repo_name = ?, repo_visibility = ?, repo_url = ?, "
            "setup_state = ?, rdp_username = ?, password_ciphertext = ?, "
            "password_generated = ?, session_minutes = ?, preferred_connection_mode = ?, updated_at = ? WHERE user_id = ?",
            (
                repo_name,
                visibility,
                repo_url,
                setup_state,
                rdp_username,
                ciphertext,
                generated,
                minutes,
                effective_mode,
                now,
                user_id,
            ),
        )
    else:
        db.execute(
            "INSERT INTO rdp_configs (user_id, repo_owner, repo_name, repo_visibility, repo_url, "
            "setup_state, rdp_username, password_ciphertext, password_generated, session_minutes, "
            "preferred_connection_mode, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                user_id,
                login,
                repo_name,
                visibility,
                repo_url,
                setup_state,
                rdp_username,
                ciphertext,
                generated,
                minutes,
                effective_mode,
                now,
                now,
            ),
        )

    db.add_activity(user_id, "Konfigurasi RDP berhasil disimpan.", "success", "config")
    _repo_cache.pop(user_id, None)
    return public_config(user_id)


def public_config(user_id: int) -> dict[str, Any]:
    row = get_config(user_id)
    creds = credential_status(user_id)
    missing = missing_configuration(user_id)
    if row is None:
        return {
            "configured": False,
            "ready_to_start": not missing,
            "missing": missing,
            "repo_owner": None,
            "repo_name": None,
            "repo_full_name": None,
            "repo_url": None,
            "repo_visibility": None,
            "setup_state": None,
            "rdp_username": None,
            "session_minutes": None,
            "password_generated": False,
            "credentials": creds,
            "persistent_enabled": False,
            "persistent_storage_id": None,
            "persistent_updated_at": None,
            "persistent_last_sync_at": None,
            "persistent_file_count": None,
            "persistent_size_bytes": None,
            "persistent_size_checked_at": None,
            "preferred_duration_minutes": default_duration_minutes(user_id),
            "preferred_duration_label": duration_label(default_duration_minutes(user_id)),
            "preferred_auto_run_enabled": False,
            "preferred_connection_mode": gateway.MODE_TAILSCALE,
            "connection_modes": _connection_mode_options(),
            "gateway": gateway.gateway_payload(),
            "repo_size_kb": None,
            "repo_size_checked_at": None,
        }
    owner = row["repo_owner"]
    return {
        "configured": True,
        "ready_to_start": not missing,
        "missing": missing,
        "repo_owner": owner,
        "repo_name": row["repo_name"],
        "repo_full_name": f"{owner}/{row['repo_name']}",
        "repo_url": row["repo_url"],
        "repo_visibility": row["repo_visibility"],
        "setup_state": row["setup_state"],
        "rdp_username": row["rdp_username"],
        "session_minutes": row["session_minutes"],
        "password_generated": bool(row["password_generated"]),
        "credentials": creds,
        "persistent_enabled": bool(_col(row, "persistent_enabled", 0)),
        "persistent_storage_id": _col(row, "persistent_storage_id"),
        "persistent_updated_at": _col(row, "persistent_updated_at"),
        "persistent_last_sync_at": _col(row, "persistent_last_sync_at"),
        "persistent_file_count": _col(row, "persistent_file_count"),
        "persistent_size_bytes": _col(row, "persistent_size_bytes"),
        "persistent_size_checked_at": _col(row, "persistent_size_checked_at"),
        "preferred_duration_minutes": int(_col(row, "preferred_duration_minutes") or default_duration_minutes(user_id)),
        "preferred_duration_label": duration_label(
            int(_col(row, "preferred_duration_minutes") or default_duration_minutes(user_id))
        ),
        "preferred_auto_run_enabled": bool(_col(row, "preferred_auto_run_enabled", 0)),
        "preferred_connection_mode": gateway.normalize_mode(
            _col(row, "preferred_connection_mode", gateway.MODE_TAILSCALE), gateway.MODE_TAILSCALE
        ),
        "connection_modes": _connection_mode_options(),
        "gateway": gateway.gateway_payload(),
        "repo_size_kb": _col(row, "repo_size_kb"),
        "repo_size_checked_at": _col(row, "repo_size_checked_at"),
    }


# ---------------------------------------------------------------------------
# Pilihan RUN: durasi sesi, auto-run, persistent storage
# ---------------------------------------------------------------------------
def _resolve_connection_mode(data: dict[str, Any], config) -> str:
    """Metode koneksi sesi: eksplisit dari klien menang, lalu preferensi
    tersimpan, lalu default lama Tailscale. Nilai tak dikenal ditolak;
    mode gateway wajib terkonfigurasi di server."""
    raw = data.get("connection_mode", data.get("mode"))
    if raw is not None and str(raw).strip() != "":
        mode = gateway.normalize_mode(raw, None)
        if mode is None:
            raise ConfigError("Metode koneksi tidak valid. Pilihan: Tailscale atau Public VPS Gateway.")
    elif config is not None:
        mode = gateway.normalize_mode(_col(config, "preferred_connection_mode", "tailscale"), "tailscale")
    else:
        mode = gateway.MODE_TAILSCALE
    if mode == gateway.MODE_GATEWAY:
        try:
            gateway.require_configured()
        except gateway.GatewayError as exc:
            raise ConfigError(str(exc)) from exc
    return mode


def validate_start_selection(data: dict[str, Any] | None, user_id: int) -> dict[str, Any]:
    """Validasi pilihan sebelum RUN secara ketat di backend.

    - ``duration_minutes`` bila dikirim klien WAJIB termasuk preset
      ALLOWED_SESSION_MINUTES; nilai lain ditolak (bukan diam-diam diubah),
      agar manipulasi request tidak dapat memperpanjang sesi.
    - Bila tidak dikirim (jalur lama/form native tanpa pilihan), dipakai
      durasi dari konfigurasi tersimpan yang sudah tervalidasi saat simpan.
    - ``auto_run_enabled`` hanya dipertahankan untuk durasi 6 jam; untuk
      durasi lain dipaksa nonaktif di server apa pun isi request klien.
    - ``persistent_enabled`` bila dikirim dipakai apa adanya (divalidasi
      sebagai boolean); bila tidak dikirim mengikuti preferensi tersimpan.
    """
    data = data if isinstance(data, dict) else {}
    config = get_config(user_id)
    allowed = [int(m) for m in (_cfg("ALLOWED_SESSION_MINUTES", ALLOWED_SESSION_MINUTES) or ALLOWED_SESSION_MINUTES)]

    raw_duration = data.get("duration_minutes", data.get("session_minutes"))
    if raw_duration is None or raw_duration == "":
        # Tanpa pilihan eksplisit: preferensi tersimpan dari halaman RDP
        # dipakai lebih dulu, lalu durasi konfigurasi lama (kompatibilitas).
        preferred = _col(config, "preferred_duration_minutes")
        if preferred and int(preferred) in allowed:
            duration = int(preferred)
            auto_run = _resolve_auto_run(data, config, duration)
            return {
                "duration_minutes": duration,
                "auto_run_enabled": auto_run,
                "persistent_enabled": _resolve_persistent(data, config),
                "backup_auto_restore_enabled": _resolve_auto_restore(data, config),
                "connection_mode": _resolve_connection_mode(data, config),
            }
        configured = int(_col(config, "session_minutes", 0) or 0)
        if not configured:
            raise ConfigError("Pilih durasi sesi terlebih dahulu.")
        if configured < int(_cfg("MIN_SESSION_MINUTES", 5)) or configured > int(_cfg("RDP_JOB_TIMEOUT_MINUTES", 360)):
            raise ConfigError("Durasi sesi pada konfigurasi tidak valid. Simpan ulang konfigurasi di Settings.")
        duration = configured
    else:
        if isinstance(raw_duration, bool):
            raise ConfigError("Durasi sesi tidak valid.")
        try:
            # int("60.5") gagal di sini; float 60.0 dari JSON diterima bila bulat.
            duration = int(raw_duration)
            if isinstance(raw_duration, float) and raw_duration != duration:
                raise ValueError("not integral")
        except (TypeError, ValueError) as exc:
            raise ConfigError("Durasi sesi harus berupa angka.") from exc
        if duration not in allowed:
            choices = ", ".join(duration_label(m) for m in allowed)
            raise ConfigError(f"Durasi sesi tidak valid. Pilihan yang tersedia: {choices}.")

    return {
        "duration_minutes": duration,
        "auto_run_enabled": _resolve_auto_run(data, config, duration),
        "persistent_enabled": _resolve_persistent(data, config),
        "backup_auto_restore_enabled": _resolve_auto_restore(data, config),
        "connection_mode": _resolve_connection_mode(data, config),
    }


def _resolve_auto_run(data: dict[str, Any], config, duration: int) -> bool:
    """Auto-run eksplisit menang; bila tidak dikirim, preferensi tersimpan."""
    if "auto_run_enabled" in data or "auto_run" in data:
        raw = data.get("auto_run_enabled", data.get("auto_run", False))
        wanted = _truthy(raw)
    else:
        wanted = bool(_col(config, "preferred_auto_run_enabled", 0))
    return wanted and int(duration) == int(_cfg("AUTO_RUN_SESSION_MINUTES", AUTO_RUN_DURATION_MINUTES))


def _resolve_persistent(data: dict[str, Any], config) -> bool:
    if "persistent_enabled" in data or "persistent" in data:
        return _truthy(data.get("persistent_enabled", data.get("persistent")))
    return bool(_col(config, "persistent_enabled", 0))


def _resolve_auto_restore(data: dict[str, Any], config) -> bool:
    """Auto-restore eksplisit menang; selain itu preferensi tersimpan.

    Default True mempertahankan perilaku lama (persistent aktif selalu
    direstore). Nilai ini hanya bermakna bila persistent aktif.
    """
    if "backup_auto_restore_enabled" in data or "auto_restore_enabled" in data or "restore_enabled" in data:
        raw = data.get("backup_auto_restore_enabled", data.get("auto_restore_enabled", data.get("restore_enabled")))
        return _truthy(raw)
    return bool(_col(config, "backup_auto_restore_enabled", 1))


def set_rdp_preferences(user_id: int, data: dict[str, Any] | None) -> dict[str, Any]:
    """Simpan preferensi durasi/auto-run dari halaman RDP.

    Durasi yang dikirim wajib preset; auto-run dipaksa mati selain 6 jam.
    Preferensi inilah yang dipakai START berikutnya (termasuk dari halaman
    Kontrol RDP yang tidak lagi memuat pemilih durasi).
    """
    data = data if isinstance(data, dict) else {}
    config = get_config(user_id)
    if config is None:
        raise ConfigError("Konfigurasi RDP belum dibuat. Simpan konfigurasi terlebih dahulu di Settings.")
    allowed = [int(m) for m in (_cfg("ALLOWED_SESSION_MINUTES", ALLOWED_SESSION_MINUTES) or ALLOWED_SESSION_MINUTES)]
    duration = _col(config, "preferred_duration_minutes")
    if not duration or int(duration) not in allowed:
        duration = default_duration_minutes(user_id)
    raw_duration = data.get("duration_minutes", data.get("session_minutes"))
    if raw_duration is not None and raw_duration != "":
        if isinstance(raw_duration, bool):
            raise ConfigError("Durasi sesi tidak valid.")
        try:
            candidate = int(raw_duration)
            if isinstance(raw_duration, float) and raw_duration != candidate:
                raise ValueError("not integral")
        except (TypeError, ValueError) as exc:
            raise ConfigError("Durasi sesi harus berupa angka.") from exc
        if candidate not in allowed:
            choices = ", ".join(duration_label(m) for m in allowed)
            raise ConfigError(f"Durasi sesi tidak valid. Pilihan yang tersedia: {choices}.")
        duration = candidate
    if "auto_run_enabled" in data or "auto_run" in data:
        auto_run = _truthy(data.get("auto_run_enabled", data.get("auto_run", False)))
    else:
        auto_run = bool(_col(config, "preferred_auto_run_enabled", 0))
    if int(duration) != int(_cfg("AUTO_RUN_SESSION_MINUTES", AUTO_RUN_DURATION_MINUTES)):
        auto_run = False
    connection_mode = _resolve_connection_mode(data, config)
    db.execute(
        "UPDATE rdp_configs SET preferred_duration_minutes = ?, preferred_auto_run_enabled = ?, "
        "preferred_connection_mode = ? WHERE user_id = ?",
        (int(duration), 1 if auto_run else 0, connection_mode, user_id),
    )
    security_audit(
        user_id,
        "rdp_preferences_saved",
        f"duration={int(duration)} auto_run={bool(auto_run)} mode={connection_mode}",
    )
    return {
        "duration_minutes": int(duration),
        "duration_label": duration_label(int(duration)),
        "auto_run_enabled": bool(auto_run),
        "connection_mode": connection_mode,
        "connection_mode_label": gateway.mode_label(connection_mode),
    }


def persistent_payload(user_id: int) -> dict[str, Any]:
    """Status persistent storage milik pengguna (dari DB, tanpa panggilan API)."""
    config = get_config(user_id)
    base = {
        "enabled": False,
        "storage_id": None,
        "has_storage": False,
        "updated_at": None,
        "last_sync_at": None,
        "file_count": None,
        "size_bytes": None,
        "size_checked_at": None,
        "size_truncated": False,
        "auto_restore_enabled": True,
        "max_mb": int(_cfg("PERSISTENT_MAX_MB", 100) or 100),
        "directory": str(_cfg("PERSISTENT_DIR", "persistent-data") or "persistent-data"),
    }
    if config is None:
        return base
    storage_id = _col(config, "persistent_storage_id")
    base.update(
        {
            "enabled": bool(_col(config, "persistent_enabled", 0)),
            "storage_id": storage_id,
            "has_storage": bool(storage_id),
            "updated_at": _col(config, "persistent_updated_at"),
            "last_sync_at": _col(config, "persistent_last_sync_at"),
            "file_count": _col(config, "persistent_file_count"),
            "size_bytes": _col(config, "persistent_size_bytes"),
            "size_checked_at": _col(config, "persistent_size_checked_at"),
            "auto_restore_enabled": bool(_col(config, "backup_auto_restore_enabled", 1)),
        }
    )
    return base


def set_persistent_enabled(user_id: int, enabled: bool) -> dict[str, Any]:
    """Aktifkan/nonaktifkan persistent storage untuk sesi berikutnya.

    Menonaktifkan TIDAK menghapus data lama: file di persistent-data/ pada
    repository pengguna dibiarkan utuh dan hanya tidak dipakai/diperbarui
    selama nonaktif. Mengaktifkan pertama kali membuat storage_id stabil
    milik pengguna (tidak bergantung alamat IP sesi).
    """
    config = get_config(user_id)
    if config is None:
        raise ConfigError("Konfigurasi RDP belum dibuat. Simpan konfigurasi terlebih dahulu di Settings.")
    storage_id = _col(config, "persistent_storage_id")
    if enabled and not storage_id:
        storage_id = uuid.uuid4().hex
    db.execute(
        "UPDATE rdp_configs SET persistent_enabled = ?, persistent_storage_id = ?, "
        "persistent_updated_at = ? WHERE user_id = ?",
        (1 if enabled else 0, storage_id, db.iso(), user_id),
    )
    security_audit(user_id, "persistent_storage_toggled", f"enabled={bool(enabled)}")
    return persistent_payload(user_id)


def _persistent_entries(client: GitHubClient, full_name: str) -> tuple[list[dict[str, Any]], bool]:
    """Entri blob di bawah folder persistent-data/ pada repository pengguna."""
    prefix = str(_cfg("PERSISTENT_DIR", "persistent-data") or "persistent-data").strip("/") + "/"
    try:
        entries, truncated = client.get_tree_recursive(full_name)
    except GitHubError as exc:
        if exc.status == 404:
            return [], False
        raise
    blobs = [
        entry for entry in entries if entry.get("type") == "blob" and str(entry.get("path", "")).startswith(prefix)
    ]
    return blobs, truncated


def refresh_persistent_size(user_id: int) -> dict[str, Any]:
    """Hitung ulang ukuran persistent data dari repository dan cache di DB."""
    config = get_config(user_id)
    if config is None:
        raise ConfigError("Konfigurasi RDP belum dibuat. Simpan konfigurasi terlebih dahulu di Settings.")
    full_name = f"{config['repo_owner']}/{config['repo_name']}"
    client = client_for_user(user_id)
    blobs, truncated = _persistent_entries(client, full_name)
    total = 0
    for entry in blobs:
        try:
            total += int(entry.get("size") or 0)
        except (TypeError, ValueError):
            continue
    db.execute(
        "UPDATE rdp_configs SET persistent_file_count = ?, persistent_size_bytes = ?, "
        "persistent_size_checked_at = ? WHERE user_id = ?",
        (len(blobs), total, db.iso(), user_id),
    )
    payload = persistent_payload(user_id)
    payload["size_truncated"] = truncated
    return payload


def reset_persistent_data(user_id: int) -> dict[str, Any]:
    """Hapus SELURUH persistent data milik pengguna dari repository-nya.

    Hanya repository milik pengguna ini yang disentuh. Ditolak bila ada sesi
    aktif (runner yang sedang berjalan dapat menulis snapshot baru dan
    mengembalikan data yang baru saja dihapus). Setelah terhapus terverifikasi,
    storage_id dirotasi dan cache ukuran dikosongkan. Preferensi aktif/nonaktif
    tidak berubah.
    """
    config = get_config(user_id)
    if config is None:
        raise ConfigError("Konfigurasi RDP belum dibuat.")
    if _active_session_for(user_id):
        raise ActiveSessionError("Hentikan sesi RDP aktif terlebih dahulu sebelum mereset data RDP.")
    full_name = f"{config['repo_owner']}/{config['repo_name']}"
    client = client_for_user(user_id)
    blobs, _truncated = _persistent_entries(client, full_name)
    deleted = 0
    for entry in blobs:
        path = str(entry.get("path", ""))
        sha = str(entry.get("sha", ""))
        if not path or not sha:
            continue
        client.delete_file(full_name, path, sha, "Kochengsdex: reset persistent RDP data")
        deleted += 1
    remaining, _ = _persistent_entries(client, full_name)
    if remaining:
        raise ConfigError(
            f"Reset belum lengkap: {len(remaining)} file masih tersisa di repository. "
            "Coba lagi beberapa saat, lalu periksa repository Anda."
        )
    now = db.iso()
    db.execute(
        "UPDATE rdp_configs SET persistent_storage_id = ?, persistent_file_count = 0, "
        "persistent_size_bytes = 0, persistent_last_sync_at = NULL, persistent_updated_at = ?, "
        "persistent_size_checked_at = ? WHERE user_id = ?",
        (uuid.uuid4().hex, now, now, user_id),
    )
    db.add_activity(user_id, f"Data RDP tersimpan direset ({deleted} file dihapus permanen).", "warning", "persistent")
    security_audit(user_id, "persistent_storage_reset", f"deleted_files={deleted}")
    _oplog("RDP_PERSISTENT_RESET", user_id, deleted_files=deleted)
    return {"deleted_files": deleted, "persistent": persistent_payload(user_id)}


def set_auto_run(user_id: int, enabled: bool) -> dict[str, Any]:
    """Aktifkan/nonaktifkan auto-run pada sesi terakhir milik pengguna."""
    row = latest_session_row(user_id)
    if row is None:
        raise ConfigError("Belum ada sesi RDP. Auto-run dipilih bersama durasi 6 jam saat START.")
    duration = _col(row, "duration_minutes")
    auto_duration = int(_cfg("AUTO_RUN_SESSION_MINUTES", AUTO_RUN_DURATION_MINUTES))
    if duration is None:
        # Sesi lama: turunkan dari jendela waktu tersimpan.
        started = db.parse_iso(row["started_at"])
        expires = db.parse_iso(row["expires_at"])
        duration = int((expires - started).total_seconds() // 60) if started and expires else None
    if enabled and duration != auto_duration:
        raise ConfigError("Auto-run hanya tersedia untuk masa aktif 6 jam.")
    now = db.utcnow()
    expires = db.parse_iso(row["expires_at"])
    if not enabled:
        db.execute(
            "UPDATE rdp_sessions SET auto_run_enabled = 0, auto_run_state = 'disabled', "
            "auto_run_next_at = NULL WHERE id = ?",
            (row["id"],),
        )
    else:
        state = "armed"
        next_at = None
        if row["status"] == EXPIRED_STATUS or (
            row["status"] == "completed" and expires and expires <= now and not row["cancel_requested"]
        ):
            state = "pending"
            next_at = db.iso(now)
        db.execute(
            "UPDATE rdp_sessions SET auto_run_enabled = 1, auto_run_state = ?, auto_run_next_at = ?, "
            "auto_run_attempts = 0, auto_run_last_error = NULL WHERE id = ?",
            (state, next_at, row["id"]),
        )
    security_audit(user_id, "auto_run_toggled", f"enabled={bool(enabled)} session={row['id']}")
    fresh = latest_session_row(user_id)
    return public_session(fresh)


def _percent(used: int | None, total: int | None) -> float | None:
    if used is None or not total:
        return None
    return round(min(100.0, max(0.0, used * 100.0 / total)), 1)


def resources_payload(user_id: int) -> dict[str, Any]:
    """Ringkasan resource aktual untuk Dashboard.

    Nilai terpakai hanya berasal dari snapshot runner terakhir
    (metrics.json/connection.json yang ditulis setup.ps1 pada mesin RDP).
    Bila belum ada sampel, usage = None (UI menampilkan "—", bukan angka
    karangan) dan kapasitas memakai spesifikasi standar runner
    windows-latest yang dilabeli apa adanya.
    """
    row = latest_session_row(user_id)
    config = get_config(user_id)
    std_cpu = int(_cfg("RUNNER_STANDARD_CPU_COUNT", 4) or 4)
    std_ram = int(_cfg("RUNNER_STANDARD_RAM_BYTES", 16 * 1024**3) or 16 * 1024**3)
    std_disk = int(_cfg("RUNNER_STANDARD_DISK_BYTES", 14 * 1024**3) or 14 * 1024**3)

    cpu_load = _col(row, "runner_cpu_load_percent") if row else None
    cpu_count = _col(row, "runner_cpu_count") if row else None
    ram_total = _col(row, "runner_ram_total_bytes") if row else None
    ram_free = _col(row, "runner_ram_free_bytes") if row else None
    disk_total = _col(row, "runner_disk_total_bytes") if row else None
    disk_free = _col(row, "runner_disk_free_bytes") if row else None
    sampled_at = _col(row, "runner_metrics_at") if row else None
    has_metrics = bool(sampled_at and (ram_total or disk_total or cpu_load is not None))

    ram_used = (int(ram_total) - int(ram_free)) if ram_total and ram_free is not None else None
    disk_used = (int(disk_total) - int(disk_free)) if disk_total and disk_free is not None else None

    persistent = persistent_payload(user_id)
    max_bytes = int(persistent["max_mb"]) * 1024 * 1024
    persistent_used = persistent["size_bytes"]

    active = bool(row and _session_is_active(row))

    def _read_status(available: bool) -> str:
        if not active:
            return "no_session"
        if not available:
            return "unavailable"
        sampled = db.parse_iso(sampled_at)
        if sampled and (db.utcnow() - sampled) > timedelta(minutes=10):
            return "stale"
        return "ok"

    return {
        "sampled_at": sampled_at if has_metrics else None,
        "source": "runner" if has_metrics else "standard",
        "cpu": {
            "load_percent": round(float(cpu_load), 1) if cpu_load is not None else None,
            "count": int(cpu_count) if cpu_count else std_cpu,
            "status": _read_status(cpu_load is not None),
            "capacity_label": f"{int(cpu_count) if cpu_count else std_cpu} core (runner windows-latest)",
        },
        "ram": {
            "total_bytes": int(ram_total) if ram_total else std_ram,
            "free_bytes": int(ram_free) if ram_free is not None else None,
            "used_bytes": ram_used,
            "status": _read_status(ram_used is not None),
            "used_percent": _percent(ram_used, int(ram_total) if ram_total else std_ram)
            if ram_used is not None
            else None,
        },
        "disk": {
            "total_bytes": int(disk_total) if disk_total else std_disk,
            "free_bytes": int(disk_free) if disk_free is not None else None,
            "used_bytes": disk_used,
            "status": _read_status(disk_used is not None),
            "used_percent": _percent(disk_used, int(disk_total) if disk_total else std_disk)
            if disk_used is not None
            else None,
        },
        "persistent": {
            **persistent,
            "capacity_bytes": max_bytes,
            "used_percent": _percent(persistent_used, max_bytes) if persistent_used is not None else None,
        },
        "repository": {
            "size_kb": _col(config, "repo_size_kb") if config else None,
            "size_checked_at": _col(config, "repo_size_checked_at") if config else None,
            "full_name": f"{config['repo_owner']}/{config['repo_name']}" if config else None,
        },
        "session": {
            "active": active,
            "status_label": _status_label(row, active) if row else "Belum ada sesi",
            "ip": row["ip"] if row else None,
            "hostname": row["hostname"] if row else None,
            "username": row["rdp_username"] if row else None,
            "started_at": row["started_at"] if row else None,
            "expires_at": row["expires_at"] if row else None,
            "remaining_seconds": _remaining_seconds(row["expires_at"]) if row and active else 0,
            "connection_ready": bool(row and row["connection_ready"]),
        },
    }


def refresh_storage_caches(limit: int | None = None) -> int:
    """Perbarui cache ukuran storage dari GitHub (dipanggil scheduler).

    Membaca kondisi aktual: ukuran persistent dari git tree repository dan
    ukuran repository dari GitHub API. Kegagalan per pengguna hanya dicatat;
    nilai cache lama (beserta timestamp pemeriksaannya) dipertahankan apa
    adanya, tidak diganti angka palsu. Dibatasi per panggilan agar kuota API
    terjaga, dan hanya untuk pengguna yang cache-nya sudah melewati umur.
    """
    try:
        from flask import current_app as _app

        interval_min = int(_app.config.get("STORAGE_CACHE_REFRESH_MINUTES", 10) or 10)
        batch = int(_app.config.get("STORAGE_CACHE_REFRESH_BATCH", 3) or 3)
    except Exception:  # pragma: no cover
        interval_min, batch = 10, 3
    if limit is not None:
        batch = int(limit)
    cutoff = db.iso(db.utcnow() - timedelta(minutes=max(1, interval_min)))
    rows = db.query_all(
        "SELECT user_id, repo_owner, repo_name, persistent_size_checked_at, repo_size_checked_at "
        "FROM rdp_configs WHERE persistent_size_checked_at IS NULL OR persistent_size_checked_at <= ? "
        "OR repo_size_checked_at IS NULL OR repo_size_checked_at <= ? ORDER BY user_id LIMIT ?",
        (cutoff, cutoff, max(1, batch) * 3),
    )
    refreshed = 0
    for row in rows:
        if refreshed >= batch:
            break
        user_id = int(row["user_id"])
        did = False
        p_checked = _col(row, "persistent_size_checked_at")
        if not p_checked or p_checked <= cutoff:
            try:
                refresh_persistent_size(user_id)
                did = True
            except Exception:
                current_app.logger.warning("Refresh ukuran persistent gagal user=%s", user_id)
        r_checked = _col(row, "repo_size_checked_at")
        if not r_checked or r_checked <= cutoff:
            try:
                client = client_for_user(user_id)
                repo = client.get_repository(f"{row['repo_owner']}/{row['repo_name']}")
                size_kb = repo.get("size")
                db.execute(
                    "UPDATE rdp_configs SET repo_size_kb = ?, repo_size_checked_at = ? WHERE user_id = ?",
                    (int(size_kb) if size_kb is not None else None, db.iso(), user_id),
                )
                did = True
            except GitHubError as exc:
                if exc.status == 404:
                    db.execute(
                        "UPDATE rdp_configs SET repo_size_kb = NULL, repo_size_checked_at = ? WHERE user_id = ?",
                        (db.iso(), user_id),
                    )
                    did = True
                else:
                    current_app.logger.warning("Refresh ukuran repository gagal user=%s", user_id)
            except Exception:
                current_app.logger.warning("Refresh ukuran repository gagal user=%s", user_id)
        if did:
            refreshed += 1
    return refreshed


def activity_items(
    user_id: int,
    limit: int = 50,
    level: str | None = None,
    source: str | None = None,
    query: str | None = None,
) -> list[dict[str, Any]]:
    """Activity log milik SATU pengguna dengan filter opsional (terbaru dulu)."""
    clauses = ["user_id = ?"]
    params: list[Any] = [user_id]
    if level in {"info", "success", "warning", "error"}:
        clauses.append("level = ?")
        params.append(level)
    if source:
        clauses.append("source = ?")
        params.append(source[:80])
    if query:
        escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        clauses.append("message LIKE ? ESCAPE '\\'")
        params.append(f"%{escaped[:120]}%")
    limit = max(1, min(int(limit or 50), 200))
    rows = db.query_all(
        "SELECT id, level, source, message, created_at FROM activity_logs WHERE "
        + " AND ".join(clauses)
        + " ORDER BY id DESC LIMIT ?",
        (*params, limit),
    )
    return [dict(row) for row in rows]


def activity_sources(user_id: int) -> list[str]:
    rows = db.query_all(
        "SELECT DISTINCT source FROM activity_logs WHERE user_id = ? ORDER BY source",
        (user_id,),
    )
    return [str(row["source"]) for row in rows]


# ---------------------------------------------------------------------------
# Template proyek
# ---------------------------------------------------------------------------
def _read_template_files(exclude: set[str] | None = None) -> dict[str, bytes]:
    root = Path(current_app.config["RDP_TEMPLATE_DIR"])
    if not root.exists():
        raise ConfigError("Direktori template RDP tidak ditemukan. Instalasi aplikasi tidak lengkap.")
    exclude = exclude or set()
    files: dict[str, bytes] = {}
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        if relative in exclude:
            continue
        if any(part in {".git", "__pycache__", ".venv", "node_modules"} for part in path.parts):
            continue
        if path.suffix in {".pyc", ".pyo"} or path.name == ".DS_Store":
            continue
        files[relative] = path.read_bytes()
    if not any(name.endswith("kochengsdex-rdp.yml") for name in files):
        raise ConfigError("Template RDP tidak memiliki workflow Kochengsdex.")
    return files


def _marker_payload() -> bytes:
    return json.dumps(
        {
            "managed_by": "kochengsdex-web-control-panel",
            "template_version": int(_cfg("RDP_TEMPLATE_VERSION", 2) or 2),
            "installed_at": db.iso(),
        },
        indent=2,
    ).encode("utf-8")


def _marker_version(marker_text: str | None) -> int:
    if not marker_text:
        return 0
    try:
        return int((json.loads(marker_text) or {}).get("template_version") or 0)
    except (ValueError, TypeError):
        return 0


def ensure_repository(
    client: GitHubClient,
    user,
    config,
    force_upload: bool = False,
    progress=None,
) -> dict[str, Any]:
    login = user["login"]
    full_name = f"{login}/{config['repo_name']}"
    created = False
    repo: dict[str, Any]

    files: dict[str, bytes] | None = None
    try:
        repo = client.get_repository(full_name)
    except GitHubError as exc:
        if exc.status != 404:
            raise
        repo = None
    if repo is None:
        # Baca template SEBELUM membuat repository: template yang hilang
        # harus gagal di sini, bukan menyisakan repository kosong yang
        # tampak "berhasil dibuat" tetapi tidak berisi proyek RDP.
        files = _read_template_files()
        repo = client.create_repository(
            config["repo_name"],
            private=(config["repo_visibility"] != "public"),
            description=current_app.config["RDP_REPO_DESCRIPTION"],
        )
        created = True

    owner = (repo.get("owner") or {}).get("login", "")
    if owner.lower() != login.lower():
        raise ConfigError("Repository yang dikonfigurasi bukan milik akun GitHub Anda. Gunakan nama repository lain.")

    desired_private = config["repo_visibility"] != "public"
    if bool(repo.get("private")) != desired_private:
        repo = client.update_repository(full_name, private=desired_private)
        repo["html_url"] = repo.get("html_url") or f"https://github.com/{full_name}"

    marker = client.get_file_text(full_name, current_app.config["MARKER_FILE"])
    managed = marker is not None
    # Template lama (marker versi kecil) WAJIB diunggah ulang agar perbaikan
    # setup.ps1/workflow sampai ke repository pengguna yang sudah terprovision.
    # Upload memakai git tree dengan base_tree sehingga file pengguna lain
    # (termasuk persistent-data/ dan metrics.json) tidak terhapus.
    outdated_template = managed and _marker_version(marker) < int(
        current_app.config.get("RDP_TEMPLATE_VERSION", 2) or 2
    )
    if not managed and not created:
        size = int(repo.get("size") or 0)
        if size > 0:
            raise ConfigError(
                f"Repository '{full_name}' sudah ada dan berisi file lain. "
                "Pilih nama repository berbeda agar file Anda tidak tertimpa."
            )

    needs_upload = created or force_upload or outdated_template or config["setup_state"] != "provisioned"
    if not needs_upload:
        workflow = client.get_workflow(full_name, current_app.config["RDP_WORKFLOW_FILE"])
        if workflow is None or client.get_file_text(full_name, "scripts/setup.ps1") is None:
            needs_upload = True
    if not managed and created:
        needs_upload = True

    uploaded = False
    if needs_upload:
        if progress:
            progress("Menyiapkan file proyek Kochengsdex")
        exclude: set[str] = set()
        if not created:
            # Jangan menimpa connection.json yang sedang dipakai sesi berjalan.
            if client.get_contents(full_name, current_app.config["CONNECTION_FILE"]):
                exclude.add(current_app.config["CONNECTION_FILE"])
        if files is None:
            files = _read_template_files(exclude=exclude)
        files[current_app.config["MARKER_FILE"]] = _marker_payload()
        client.upload_files(
            full_name,
            files,
            "chore: provision proyek Kochengsdex RDP",
        )
        uploaded = True
        # Verifikasi isi benar-benar ada di repository sebelum workflow
        # dijalankan — repository kosong tidak boleh lolos sebagai sukses.
        # GitHub API dapat membutuhkan beberapa saat untuk konsisten
        # terlihat setelah commit dibuat, jadi verifikasi diulang otomatis
        # (tanpa meminta pengguna menekan START lagi).
        verified = False
        for _attempt in range(10):
            verified_workflow = client.get_file_text(
                full_name, f".github/workflows/{current_app.config['RDP_WORKFLOW_FILE']}"
            )
            verified_setup = client.get_file_text(full_name, "scripts/setup.ps1")
            if verified_workflow is not None and verified_setup is not None:
                verified = True
                break
            time.sleep(2)
        if not verified:
            raise ConfigError(
                "File proyek belum terverifikasi di repository setelah upload. "
                "Coba START RDP lagi atau gunakan Sinkronkan file di halaman Repository."
            )
        _oplog("RDP_PROVISIONING", int(user["id"]), stage="upload_verified", repo=full_name)

    client.set_actions_workflow_permissions(full_name)
    if progress and (created or uploaded):
        progress("Repository dan file proyek siap")

    db.execute(
        "UPDATE rdp_configs SET repo_owner = ?, repo_url = ?, setup_state = 'provisioned', "
        "updated_at = ? WHERE user_id = ?",
        (
            login,
            repo.get("html_url"),
            db.iso(),
            user["id"],
        ),
    )
    _repo_cache.pop(int(user["id"]), None)

    return {
        "full_name": full_name,
        "branch": repo.get("default_branch") or "main",
        "url": repo.get("html_url"),
        "private": bool(repo.get("private")),
        "created": created,
        "uploaded": uploaded,
        "managed": managed or created,
    }


def sync_repository(user_id: int) -> dict[str, Any]:
    user = db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    config = get_config(user_id)
    if user is None or config is None:
        raise ConfigError("Konfigurasi RDP belum dibuat.")
    client = client_for_user(user_id)
    result = ensure_repository(client, user, config, force_upload=True)
    db.add_activity(
        user_id,
        "File proyek Kochengsdex disinkronkan ke repository.",
        "success",
        "repository",
    )
    return result


# ---------------------------------------------------------------------------
# Provisioning
# ---------------------------------------------------------------------------
def _set_progress(session_id: int, phase: str, note: str | None = None, status: str | None = None) -> None:
    fields = ["phase = ?", "progress_note = ?"]
    values: list[Any] = [phase, (note or "")[:500]]
    if status:
        fields.append("status = ?")
        values.append(status)
    values.append(session_id)
    db.execute(
        f"UPDATE rdp_sessions SET {', '.join(fields)} WHERE id = ?",
        values,
    )


def _mark_session_failed(session_id: int, user_id: int, message: str) -> None:
    db.execute(
        "UPDATE rdp_sessions SET status = 'completed', conclusion = 'failure', "
        "phase = 'failed', error = ?, finished_at = ?, last_checked_at = ? WHERE id = ?",
        (message[:1000], db.iso(), db.iso(), session_id),
    )
    gateway.release_tunnel(session_id)
    agent_tokens.revoke_token(session_id)
    db.add_activity(user_id, message[:500], "error", "provisioning")


def _oplog(event: str, user_id: int, session_id: int | None = None, **fields: Any) -> None:
    """Log operasi terstruktur yang aman: hanya ID, status, dan nama tahap.

    DILARANG mencatat token, auth key, password, client secret, atau cookie
    melalui helper ini — hanya nilai non-sensitif yang diteruskan pemanggil.
    """
    detail = " ".join(f"{key}={value}" for key, value in fields.items() if value is not None)
    current_app.logger.info(
        "%s user_id=%s session_id=%s %s", event, user_id, session_id if session_id is not None else "-", detail
    )


def _worker(app, user_id: int, session_id: int) -> None:
    try:
        with app.app_context():
            _provision(app, user_id, session_id)
    finally:
        with _worker_lock:
            _active_workers.discard(user_id)


def _provision(app, user_id: int, session_id: int) -> None:
    try:
        user = db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
        config = get_config(user_id)
        if user is None or config is None:
            raise ConfigError("Konfigurasi RDP tidak ditemukan.")

        _set_progress(session_id, "validating", "Memvalidasi konfigurasi dan kredensial")
        token, source = resolve_github_token(user_id)
        client = GitHubClient(token, api_url=current_app.config["GITHUB_API_URL"])
        info = client.check_token()
        if str(info.get("login", "")).lower() != str(user["login"]).lower():
            raise ConfigError("Token GitHub tidak lagi cocok dengan akun yang login. Simpan token baru di Settings.")
        _oplog("GITHUB_AUTH_CHECK", user_id, session_id, source=source, result="ok")

        session_row = db.query_one("SELECT * FROM rdp_sessions WHERE id = ?", (session_id,))
        run_mode = gateway.normalize_mode(_col(session_row, "connection_mode", "tailscale"), "tailscale")
        tailscale_key = ""
        if run_mode != gateway.MODE_GATEWAY:
            tailscale_row = _credential_row(user_id, "tailscale")
            if tailscale_row is None:
                raise ConfigError("Tailscale auth key belum disimpan.")
            tailscale_key = decrypt_text(tailscale_row["ciphertext"])
        password = decrypt_text(config["password_ciphertext"])
        # Durasi & persistent adalah snapshot pilihan saat RUN (sudah
        # divalidasi backend), bukan nilai konfigurasi yang mungkin berubah
        # di tengah provisioning.
        run_duration = int(_col(session_row, "duration_minutes", 0) or config["session_minutes"])
        run_persistent = bool(_col(session_row, "persistent_enabled", _col(config, "persistent_enabled", 0)))

        _set_progress(session_id, "preparing_repository", "Menyiapkan repository GitHub")

        def progress(note: str) -> None:
            _set_progress(session_id, "preparing_repository", note)

        repo = ensure_repository(client, user, config, progress=progress)
        full_name = repo["full_name"]
        _oplog(
            "RDP_PROVISIONING", user_id, session_id, stage="repository_ready", repo=full_name, branch=repo.get("branch")
        )
        db.execute(
            "UPDATE rdp_sessions SET repo_full_name = ? WHERE id = ?",
            (full_name, session_id),
        )

        if _cancel_requested(session_id):
            gateway.release_tunnel(session_id)
            agent_tokens.revoke_token(session_id)
            _set_progress(session_id, "cancelled", "Provisioning dibatalkan", "cancelled")
            db.execute(
                "UPDATE rdp_sessions SET conclusion = 'cancelled', finished_at = ? WHERE id = ?",
                (db.iso(), session_id),
            )
            db.add_activity(user_id, "Provisioning dibatalkan sebelum workflow dijalankan.", "warning", "provisioning")
            return

        _set_progress(session_id, "configuring_secrets", "Mengatur GitHub Actions secrets")

        # Secret mode lain dibersihkan lewat DELETE, BUKAN set kosong:
        # GitHubClient.set_secret menolak nilai kosong ("Nilai secret ...
        # kosong.") — mengosongkannya lewat set_secret menggagalkan
        # provisioning gateway sebelum workflow dispatch. Pembersihan
        # bersifat best-effort: secret lama yang tertinggal tidak dipakai
        # runner mode ini, dan kegagalan membersihkannya tidak boleh
        # menggagalkan sesi.
        def _clear_stale_secret(secret_name: str) -> None:
            try:
                client.delete_secret(full_name, secret_name)
            except GitHubError as exc:
                current_app.logger.warning("Gagal membersihkan secret lama %s repo=%s: %s", secret_name, full_name, exc)

        if run_mode == gateway.MODE_GATEWAY:
            # Runner gateway tidak pernah menerima/memakai Tailscale key.
            _clear_stale_secret("TS_AUTHKEY")
        else:
            client.set_secret(full_name, "TS_AUTHKEY", tailscale_key)
            for stale_secret in (
                "FRP_SERVER_HOST",
                "FRP_SERVER_PORT",
                "FRP_TOKEN",
                "FRPC_PROXY_NAME",
                "FRPC_REMOTE_PORT",
                "GATEWAY_TUNNEL_TOKEN",
            ):
                _clear_stale_secret(stale_secret)
        client.set_secret(full_name, "CONNECTION_MODE", run_mode)
        if run_mode == gateway.MODE_GATEWAY:
            tunnel = gateway.tunnel_for_session(session_id)
            tunnel_token = gateway.session_tunnel_token(session_id)
            if tunnel is None or not tunnel_token:
                raise ConfigError(
                    "Alokasi Public VPS Gateway untuk sesi ini tidak ditemukan. Hentikan sesi lalu coba START lagi."
                )
            client.set_secret(full_name, "FRP_SERVER_HOST", gateway.public_host())
            client.set_secret(full_name, "FRP_SERVER_PORT", str(gateway.bind_port()))
            client.set_secret(full_name, "FRP_TOKEN", gateway.shared_token())
            client.set_secret(full_name, "FRPC_PROXY_NAME", str(tunnel["proxy_name"]))
            client.set_secret(full_name, "FRPC_REMOTE_PORT", str(tunnel["gateway_port"]))
            client.set_secret(full_name, "GATEWAY_TUNNEL_TOKEN", tunnel_token)
            # Token sesi plaintext hanya hidup sampai diteruskan ke runner.
            gateway.clear_tunnel_token(session_id)
        client.set_secret(full_name, "RDP_USER", config["rdp_username"])
        client.set_secret(full_name, "RDP_PASSWORD", password)
        client.set_secret(full_name, "SESSION_MINUTES", str(run_duration))
        client.set_secret(full_name, "PERSISTENT_ENABLED", "1" if run_persistent else "0")
        run_restore = bool(_col(session_row, "backup_auto_restore_enabled", 1))
        client.set_secret(
            full_name,
            "PERSISTENT_RESTORE_ENABLED",
            "1" if (run_persistent and run_restore) else "0",
        )
        # Kocheng Runner: token agent per sesi hanya diteruskan bila
        # panel terjangkau runner dari internet; plaintext dibersihkan
        # dari DB segera setelah diteruskan ke runner.
        bot_token = agent_tokens.session_token(session_id)
        bot_base_url = str(_cfg("BOT_AGENT_BASE_URL", "") or "").strip().rstrip("/")
        if bot_token and bot_base_url:
            client.set_secret(full_name, "BOT_AGENT_TOKEN", bot_token)
            client.set_secret(full_name, "BOT_AGENT_URL", bot_base_url)
            agent_tokens.clear_token(session_id)
        client.set_secret(
            full_name,
            "PERSISTENT_MAX_MB",
            str(int(_cfg("PERSISTENT_MAX_MB", 100) or 100)),
        )
        client.set_secret(
            full_name,
            "PERSISTENT_SYNC_MINUTES",
            str(int(_cfg("PERSISTENT_SYNC_MINUTES", 5) or 5)),
        )
        # File mirip-secret (mis. .env bot) hanya boleh snapshot ke GitHub
        # bila repository privat; repo publik tidak pernah menerimanya
        # (storage panel tetap sumber kebenaran file tersebut).
        client.set_secret(
            full_name,
            "PERSISTENT_INCLUDE_SECRETS",
            "1"
            if (run_persistent and str(_col(config, "repo_visibility", "private") or "private").lower() != "public")
            else "0",
        )
        client.set_actions_workflow_permissions(full_name)
        db.add_activity(
            user_id,
            (
                "GitHub Actions secrets (FRP_SERVER_HOST, FRPC_REMOTE_PORT, RDP_USER, RDP_PASSWORD, SESSION_MINUTES) dikonfigurasi untuk Public VPS Gateway."
                if run_mode == gateway.MODE_GATEWAY
                else "GitHub Actions secrets (TS_AUTHKEY, RDP_USER, RDP_PASSWORD, SESSION_MINUTES) dikonfigurasi."
            ),
            "success",
            "repository",
        )

        if _cancel_requested(session_id):
            gateway.release_tunnel(session_id)
            agent_tokens.revoke_token(session_id)
            _set_progress(session_id, "cancelled", "Provisioning dibatalkan", "cancelled")
            db.execute(
                "UPDATE rdp_sessions SET conclusion = 'cancelled', finished_at = ? WHERE id = ?",
                (db.iso(), session_id),
            )
            db.add_activity(user_id, "Provisioning dibatalkan sebelum workflow dijalankan.", "warning", "provisioning")
            return

        _set_progress(session_id, "dispatching", "Menjalankan workflow Kochengsdex RDP Session")
        workflow_file = current_app.config["RDP_WORKFLOW_FILE"]
        known_runs = {run.get("id") for run in client.list_workflow_runs(full_name, workflow_file, per_page=20)}
        active_runs = [
            run
            for run in client.list_workflow_runs(full_name, workflow_file, per_page=20)
            if run.get("status") in ACTIVE_RUN_STATUSES
        ]
        if active_runs:
            raise ConfigError(
                "Masih ada workflow RDP yang berjalan di repository ini. Hentikan sesi tersebut terlebih dahulu."
            )

        _oplog(
            "GITHUB_WORKFLOW_DISPATCH",
            user_id,
            session_id,
            repo=full_name,
            workflow=workflow_file,
            ref=repo["branch"],
            stage="request",
        )
        client.dispatch_workflow(full_name, workflow_file, ref=repo["branch"])
        run = _discover_run(client, full_name, workflow_file, known_runs)
        if run is None:
            raise ConfigError(
                "Workflow berhasil dikirim tetapi run belum terlihat di GitHub. "
                "Buka GitHub Actions untuk memeriksa statusnya."
            )

        run_id = int(run["id"])
        _oplog(
            "GITHUB_WORKFLOW_DISPATCH",
            user_id,
            session_id,
            result="accepted",
            run_id=run_id,
            run_status=run.get("status"),
        )
        if _cancel_requested(session_id):
            try:
                client.cancel_run(full_name, run_id)
            except GitHubError:
                current_app.logger.warning("Gagal membatalkan run %s setelah stop diminta", run_id)
            db.execute(
                "UPDATE rdp_sessions SET run_id = ?, repo_full_name = ?, status = 'cancelling', "
                "phase = 'cancelling', progress_note = ?, workflow_url = ?, last_checked_at = ? "
                "WHERE id = ?",
                (
                    run_id,
                    full_name,
                    "Workflow dibatalkan atas permintaan pengguna",
                    run.get("html_url"),
                    db.iso(),
                    session_id,
                ),
            )
            db.add_activity(
                user_id,
                "Workflow yang baru dijalankan dibatalkan atas permintaan pengguna.",
                "warning",
                "workflow",
            )
            return

        run_status = run.get("status") or "queued"
        workflow_url = run.get("html_url")
        branch_tag = "" if source == "oauth" else " (PAT)"
        # Jendela sesi versi server dimulai dari waktu pembuatan run di
        # GitHub (waktu mulai aktual proses RDP). Saat koneksi pertama
        # dilaporkan siap, expires_at di-baseline ulang sekali dari waktu
        # "ready" runner (lihat _sync_run_to_db) agar waktu setup tidak
        # memakan masa aktif.
        run_created = db.parse_iso(run.get("run_started_at")) or db.parse_iso(run.get("created_at")) or db.utcnow()
        provisional_expires = run_created + timedelta(minutes=run_duration)
        db.execute(
            "UPDATE rdp_sessions SET run_id = ?, repo_full_name = ?, status = ?, phase = ?, progress_note = ?, "
            "workflow_url = ?, started_at = ?, expires_at = ?, last_checked_at = ?, "
            "password_ciphertext = ? WHERE id = ?",
            (
                run_id,
                full_name,
                run_status,
                "workflow_queued",
                "Workflow RDP dijalankan, menunggu runner",
                workflow_url,
                db.iso(run_created),
                db.iso(provisional_expires),
                db.iso(),
                config["password_ciphertext"],
                session_id,
            ),
        )
        db.add_activity(
            user_id,
            f"Workflow Kochengsdex RDP Session dijalankan{branch_tag}.",
            "success",
            "workflow",
        )
        if _cancel_requested(session_id):
            try:
                client.cancel_run(full_name, run_id)
            except GitHubError:
                current_app.logger.warning("Gagal membatalkan run %s setelah stop diminta", run_id)
            db.execute(
                "UPDATE rdp_sessions SET status = 'cancelling', phase = 'cancelling', progress_note = ? WHERE id = ?",
                ("Penghentian sesi diminta", session_id),
            )
        security_audit(user_id, "rdp_started", f"run={run_id}")
    except EncryptionError:
        _oplog("RDP_OPERATION_FAILED", user_id, session_id, stage="provisioning", error_type="EncryptionError")
        _mark_session_failed(
            session_id,
            user_id,
            "Kredensial tersimpan tidak dapat dibuka (kemungkinan ENCRYPTION_KEY server berubah). "
            "Simpan ulang konfigurasi di Settings, lalu coba START lagi.",
        )
        security_audit(user_id, "rdp_start_failed", "encryption_key_mismatch")
    except (ConfigError, GitHubError) as exc:
        _oplog(
            "RDP_OPERATION_FAILED",
            user_id,
            session_id,
            stage="provisioning",
            error_type=type(exc).__name__,
            message=str(exc)[:300],
        )
        _mark_session_failed(session_id, user_id, str(exc))
        security_audit(user_id, "rdp_start_failed", str(exc)[:200])
    except Exception:
        current_app.logger.exception("Provisioning RDP gagal untuk user %s", user_id)
        _oplog("RDP_OPERATION_FAILED", user_id, session_id, stage="provisioning", error_type="UnexpectedError")
        _mark_session_failed(
            session_id,
            user_id,
            "Terjadi kesalahan internal saat menyiapkan RDP. Periksa log server.",
        )
        security_audit(user_id, "rdp_start_failed", "internal_error")


def security_audit(user_id: int, action: str, detail: str = "") -> None:
    """Audit dari worker thread (tanpa request context)."""

    try:
        db.add_audit(user_id, action, detail)
    except Exception:  # pragma: no cover
        current_app.logger.exception("Audit worker gagal")


def _cancel_requested(session_id: int) -> bool:
    row = db.query_one("SELECT cancel_requested FROM rdp_sessions WHERE id = ?", (session_id,))
    return bool(row and row["cancel_requested"])


def _discover_run(
    client: GitHubClient,
    full_name: str,
    workflow_file: str,
    known_runs: set[int | None],
) -> dict[str, Any] | None:
    attempts = max(1, int(current_app.config["RUN_DISCOVERY_ATTEMPTS"]))
    delay = float(current_app.config["RUN_DISCOVERY_DELAY"])
    for attempt in range(attempts):
        runs = client.list_workflow_runs(full_name, workflow_file, per_page=20)
        for run in runs:
            if run.get("event") != "workflow_dispatch":
                continue
            if run.get("id") in known_runs:
                continue
            return run
        if attempt < attempts - 1:
            time.sleep(delay)
    return None


def _prepare_stale_sessions(user_id: int) -> None:
    rows = db.query_all(
        "SELECT * FROM rdp_sessions WHERE user_id = ? AND status IN (?, ?)",
        (user_id, PROVISIONING_STATUS, "cancelling"),
    )
    for row in rows:
        created = db.parse_iso(row["created_at"])
        if created is None or (db.utcnow() - created) <= timedelta(minutes=20):
            continue
        if row["status"] == "cancelling":
            if row["run_id"] is None:
                db.execute(
                    "UPDATE rdp_sessions SET status = 'cancelled', conclusion = 'cancelled', "
                    "phase = 'cancelled', progress_note = ?, finished_at = ?, last_checked_at = ? "
                    "WHERE id = ?",
                    (
                        "Provisioning dibatalkan sebelum workflow dijalankan.",
                        db.iso(),
                        db.iso(),
                        row["id"],
                    ),
                )
                db.add_activity(
                    user_id,
                    "Sesi provisioning yang tertinggal ditandai berhenti.",
                    "warning",
                    "provisioning",
                )
            continue
        _mark_session_failed(
            int(row["id"]),
            user_id,
            "Provisioning tidak selesai dan dihentikan. Silakan coba START RDP lagi.",
        )


def start_session(
    app,
    user,
    selection: dict[str, Any] | None = None,
    parent_session_id: int | None = None,
    restart_attempt: int = 0,
) -> dict[str, Any]:
    user_id = int(user["id"])
    # Akun dibanned tidak boleh menjalankan sesi baru (termasuk via auto-run).
    fresh_user = db.query_one("SELECT status FROM users WHERE id = ?", (user_id,))
    if fresh_user is not None and str(_col(fresh_user, "status", "active") or "active").lower() == "banned":
        raise ConfigError("Akun Anda dibanned dan tidak dapat menjalankan RDP.")
    choice = validate_start_selection(selection, user_id)
    missing = missing_configuration(user_id, choice.get("connection_mode"))
    if missing:
        _oplog("RDP_CONFIG_VALIDATION", user_id, result="incomplete", missing=",".join(item["key"] for item in missing))
        labels = ", ".join(item["label"] for item in missing)
        raise ConfigError(f"Konfigurasi belum lengkap: {labels}. Lengkapi terlebih dahulu di Settings.")
    _oplog("RDP_CONFIG_VALIDATION", user_id, result="ok")
    config = get_config(user_id)
    if config is None:  # pragma: no cover - missing_configuration sudah mencakup kasus ini
        raise ConfigError("Konfigurasi belum lengkap: simpan konfigurasi repository dan RDP di Settings.")

    _prepare_stale_sessions(user_id)
    # Refresh terjadwal (bukan paksa): respons START tidak boleh tertahan
    # panggilan GitHub sinkron berurutan yang bisa memakan waktu puluhan
    # detik dan menggantung klik pengguna.
    _refresh_latest(user_id)
    active = _active_session_for(user_id)
    if active:
        _oplog("RDP_OPERATION_FAILED", user_id, int(active["id"]), reason="active_session_exists")
        raise ActiveSessionError("Masih ada sesi RDP yang aktif. Hentikan sesi tersebut sebelum memulai yang baru.")

    with _worker_lock:
        if user_id in _active_workers:
            raise ActiveSessionError("Proses START RDP sedang berjalan.")
        _active_workers.add(user_id)

    # Preferensi persistent yang dikirim bersama RUN disimpan sebagai
    # preferensi akun (berlaku juga untuk sesi berikutnya); snapshot sesi
    # di bawah yang dipakai provisioning sesi ini.
    if selection and ("persistent_enabled" in selection or "persistent" in selection):
        desired = bool(choice["persistent_enabled"])
        current_flag = bool(_col(config, "persistent_enabled", 0))
        needs_storage = desired and not _col(config, "persistent_storage_id")
        if desired != current_flag or needs_storage:
            set_persistent_enabled(user_id, desired)
            config = get_config(user_id)
    storage_id = _col(config, "persistent_storage_id")
    now_dt = db.utcnow()
    try:
        cursor = db.execute(
            "INSERT INTO rdp_sessions (user_id, status, phase, progress_note, started_at, expires_at, "
            "password_ciphertext, duration_minutes, auto_run_enabled, auto_run_state, restart_attempt, "
            "parent_session_id, persistent_enabled, persistent_storage_id, backup_auto_restore_enabled, "
            "connection_mode, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                user_id,
                PROVISIONING_STATUS,
                "validating",
                "Memulai provisioning RDP",
                db.iso(now_dt),
                db.iso(now_dt + timedelta(minutes=int(choice["duration_minutes"]))),
                config["password_ciphertext"],
                int(choice["duration_minutes"]),
                1 if choice["auto_run_enabled"] else 0,
                "armed" if choice["auto_run_enabled"] else "disabled",
                int(restart_attempt or 0),
                int(parent_session_id) if parent_session_id else None,
                1 if choice["persistent_enabled"] else 0,
                storage_id,
                1 if choice.get("backup_auto_restore_enabled", True) else 0,
                choice.get("connection_mode") or gateway.MODE_TAILSCALE,
                db.iso(now_dt),
            ),
        )
        session_id = int(cursor.lastrowid)
    except sqlite3.IntegrityError as exc:
        with _worker_lock:
            _active_workers.discard(user_id)
        raise ActiveSessionError("Masih ada sesi RDP aktif atau proses START sedang berjalan.") from exc
    except Exception:
        with _worker_lock:
            _active_workers.discard(user_id)
        raise

    # Mode gateway: alokasikan port publik unik + identitas tunnel untuk
    # sesi ini SEBELUM provisioning. Kegagalan alokasi menggagalkan sesi
    # secara eksplisit (tidak pernah jatuh diam-diam ke port bersama).
    if choice.get("connection_mode") == gateway.MODE_GATEWAY:
        try:
            gateway.allocate_tunnel(
                user_id,
                session_id,
                db.iso(now_dt + timedelta(minutes=int(choice["duration_minutes"]))),
            )
        except gateway.GatewayError as exc:
            _mark_session_failed(session_id, user_id, str(exc))
            with _worker_lock:
                _active_workers.discard(user_id)
            raise ConfigError(str(exc)) from exc

    # Kocheng Runner: token agent per sesi (best-effort — kegagalan di
    # sini tidak boleh menggagalkan sesi RDP; agent tidak akan dimulai
    # dan Bot Manager melaporkan agent offline secara jujur).
    try:
        agent_tokens.allocate_token(
            user_id,
            session_id,
            db.iso(now_dt + timedelta(minutes=int(choice["duration_minutes"]))),
        )
    except Exception:
        current_app.logger.warning("Alokasi token Kocheng Runner gagal untuk sesi %s", session_id)

    db.add_activity(
        user_id,
        "START RDP diminta"
        f" (durasi {duration_label(int(choice['duration_minutes']))}"
        + f"; metode {gateway.mode_label(choice.get('connection_mode'))}"
        + ("; auto-run aktif." if choice["auto_run_enabled"] else "."),
        "info",
        "session",
    )
    security_audit(user_id, "rdp_start_requested", f"session={session_id}")
    _oplog("RDP_START_REQUEST", user_id, session_id)

    if current_app.config.get("PROVISION_ASYNC", True):
        thread = threading.Thread(
            target=_worker,
            args=(app, user_id, session_id),
            name=f"rdp-provision-{user_id}",
            daemon=True,
        )
        thread.start()
    else:
        _worker(app, user_id, session_id)

    row = db.query_one("SELECT * FROM rdp_sessions WHERE id = ?", (session_id,))
    return public_session(row)


# ---------------------------------------------------------------------------
# Monitoring
# ---------------------------------------------------------------------------
def _status_label(row, active: bool) -> str:
    if row is None:
        return "Belum ada sesi"
    status = row["status"]
    conclusion = row["conclusion"]
    phase = row["phase"] or ""
    expires = db.parse_iso(row["expires_at"])
    if _col(row, "auto_run_state") == "restarting":
        return "Restarting (auto-run)"
    if status == EXPIRED_STATUS:
        if _col(row, "auto_run_state") == "pending":
            return "Sesi kedaluwarsa — auto-run restarting"
        if _col(row, "auto_run_enabled", 0):
            return "Sesi kedaluwarsa (auto-run)"
        return "Sesi kedaluwarsa"
    if status == PROVISIONING_STATUS:
        return "Menyiapkan repository"
    if status == "cancelling":
        return "Menghentikan sesi"
    if status == "cancelled":
        return "Sesi dihentikan"
    if status in ACTIVE_RUN_STATUSES:
        if expires and expires <= db.utcnow():
            return "Kedaluwarsa"
        if row["connection_ready"]:
            return "RDP aktif"
        if phase == "connecting_gateway":
            return "Menghubungkan VPS Gateway"
        if phase in {"connecting_tailscale", "ready"}:
            return "Menghubungkan Tailscale"
        if phase == "configuring_rdp":
            return "Mengonfigurasi RDP"
        if status == "queued":
            return "Menunggu runner"
        return "Membangun desktop"
    if status == "completed":
        if conclusion == "success":
            return "Sesi selesai"
        if conclusion == "cancelled":
            return "Sesi dihentikan"
        if conclusion == "timed_out":
            return "Sesi mencapai batas waktu"
        if conclusion in {"failure", "startup_failure"}:
            return "Gagal"
    return "Tidak aktif"


def _remaining_seconds(expires_at: str | None) -> int:
    expires = db.parse_iso(expires_at)
    if expires is None:
        return 0
    return max(0, int((expires - db.utcnow()).total_seconds()))


def _auto_run_label(row, active: bool) -> str:
    enabled = bool(_col(row, "auto_run_enabled", 0))
    state = _col(row, "auto_run_state", "disabled") or "disabled"
    if state == "restarting":
        return "Restarting"
    if state == "failed":
        return "Failed"
    if row["status"] == EXPIRED_STATUS and enabled:
        return "Session Expired — auto-run restarting"
    if enabled:
        return "Auto-run Enabled"
    return "Auto-run Disabled"


def _session_duration_minutes(row) -> int | None:
    duration = _col(row, "duration_minutes")
    if duration:
        return int(duration)
    started = db.parse_iso(row["started_at"])
    expires = db.parse_iso(row["expires_at"])
    if started and expires and expires > started:
        return int((expires - started).total_seconds() // 60)
    return None


def public_session(row) -> dict[str, Any] | None:
    if row is None:
        return None
    active = _session_is_active(row)
    expires_seconds = _remaining_seconds(row["expires_at"])
    if row["connection_ready"] and expires_seconds <= 0:
        active = False
    duration_minutes = _session_duration_minutes(row)
    return {
        "id": int(row["id"]),
        "run_id": row["run_id"],
        "status": row["status"],
        "phase": row["phase"],
        "progress_note": row["progress_note"],
        "conclusion": row["conclusion"],
        "workflow_url": row["workflow_url"],
        "active": active,
        "status_label": _status_label(row, active),
        "connection_ready": bool(row["connection_ready"]),
        "ip": row["ip"],
        "hostname": row["hostname"],
        "port": row["port"],
        "rdp_username": row["rdp_username"],
        "started_at": row["started_at"],
        "expires_at": row["expires_at"],
        "finished_at": row["finished_at"],
        "remaining_seconds": expires_seconds,
        "duration_minutes": duration_minutes,
        "duration_label": duration_label(duration_minutes),
        "auto_run_enabled": bool(_col(row, "auto_run_enabled", 0)),
        "auto_run_state": _col(row, "auto_run_state", "disabled") or "disabled",
        "auto_run_label": _auto_run_label(row, active),
        "auto_run_last_error": _col(row, "auto_run_last_error"),
        "restart_attempt": int(_col(row, "restart_attempt", 0) or 0),
        "parent_session_id": _col(row, "parent_session_id"),
        "persistent_enabled": bool(_col(row, "persistent_enabled", 0)),
        "connection_mode": gateway.normalize_mode(_col(row, "connection_mode", "tailscale"), "tailscale"),
        "connection_mode_label": gateway.mode_label(_col(row, "connection_mode", "tailscale")),
        "gateway_port": _col(row, "gateway_port"),
        "gateway_public_host": gateway.public_host() or None,
        "gateway_tunnel_id": _col(row, "gateway_tunnel_id"),
        "gateway_status": _col(row, "gateway_status", "none") or "none",
        "gateway_error": _col(row, "gateway_error"),
        "error": row["error"],
        "created_at": row["created_at"],
    }


def latest_session_row(user_id: int):
    return db.query_one(
        "SELECT * FROM rdp_sessions WHERE user_id = ? ORDER BY id DESC LIMIT 1",
        (user_id,),
    )


def _metrics_from_source(source: dict[str, Any], row) -> dict[str, Any] | None:
    """Validasi snapshot metrik runner; None bila tidak ada metrik usable."""
    if not isinstance(source, dict):
        return None

    def _num(key):
        value = source.get(key)
        try:
            return float(value) if value is not None else None
        except (TypeError, ValueError):
            return None

    def _int(key):
        value = _num(key)
        return int(value) if value is not None and value >= 0 else None

    cpu_load = _num("cpu_load_percent")
    if cpu_load is not None:
        cpu_load = min(100.0, max(0.0, cpu_load))
    values = {
        "cpu_load_percent": cpu_load if cpu_load is not None else _col(row, "runner_cpu_load_percent"),
        "cpu_count": _int("cpu_count") or _col(row, "runner_cpu_count"),
        "ram_total_bytes": _int("ram_total_bytes") or _col(row, "runner_ram_total_bytes"),
        "ram_free_bytes": _int("ram_free_bytes")
        if _int("ram_free_bytes") is not None
        else _col(row, "runner_ram_free_bytes"),
        "disk_total_bytes": _int("disk_total_bytes") or _col(row, "runner_disk_total_bytes"),
        "disk_free_bytes": _int("disk_free_bytes")
        if _int("disk_free_bytes") is not None
        else _col(row, "runner_disk_free_bytes"),
    }
    if not any(values.values()):
        return None
    sampled = db.parse_iso(str(source.get("metrics_at") or "")) or db.utcnow()
    values["metrics_at"] = db.iso(sampled)
    return values


def _metrics_due(user_id: int) -> bool:
    now = time.monotonic()
    last = _metrics_last_check.get(user_id)
    if last is not None and now - last < 55:
        return False
    _metrics_last_check[user_id] = now
    return True


def _sync_run_to_db(row, client: GitHubClient, full_name: str) -> None:
    if row["status"] == EXPIRED_STATUS:
        # Status terminal lokal: scheduler backend sudah menyatakan sesi
        # kedaluwarsa. Status GitHub yang masih in_progress tidak boleh
        # menghidupkan kembali baris ini.
        return
    run = client.get_run(full_name, int(row["run_id"]))
    status = run.get("status") or row["status"]
    conclusion = run.get("conclusion")
    phase = row["phase"] or "workflow_running"
    connection_ready = int(row["connection_ready"])
    ip = row["ip"]
    hostname = row["hostname"]
    port = row["port"]
    rdp_username = row["rdp_username"]
    expires_at = row["expires_at"]
    started_at = run.get("run_started_at") or run.get("created_at") or row["started_at"]
    finished_at = run.get("updated_at") if status == "completed" else row["finished_at"]

    if status == "in_progress" and phase in {"workflow_queued", "dispatching"}:
        phase = "workflow_running"

    connection_error = None
    session_mode = gateway.normalize_mode(_col(row, "connection_mode", "tailscale"), "tailscale")
    gateway_status = _col(row, "gateway_status", "none") or "none"
    gateway_error = _col(row, "gateway_error")
    baselined = int(_col(row, "expiry_baselined", 0) or 0)
    persistent_stats: dict[str, Any] | None = None
    restore_completed = False
    metrics_update: dict[str, Any] | None = None
    # connection.json hanya perlu diambil sampai sesi dinyatakan siap;
    # setelah itu salinan di DB yang dipakai agar refresh status ringan.
    if status in {"in_progress", "completed"} and not connection_ready:
        try:
            raw = client.get_file_text(full_name, current_app.config["CONNECTION_FILE"])
            if raw:
                connection = json.loads(raw)
                run_matches = str(connection.get("run_id") or "") == str(row["run_id"])
                # Mode gateway: connection.json dari runner saja tidak
                # cukup. Identitas tunnel (tunnel_id + port alokasi panel)
                # harus cocok DAN endpoint publik sesi harus terverifikasi
                # dengan probe TCP dari panel sebelum sesi dinyatakan
                # Ready. Sebelum itu sesi tetap pada fase connecting_gateway.
                gateway_blocked = False
                if run_matches and connection.get("ready") and session_mode == gateway.MODE_GATEWAY:
                    try:
                        gw_port = int(connection.get("gateway_port") or 0)
                    except (TypeError, ValueError):
                        gw_port = 0
                    tunnel_matches = (
                        str(connection.get("gateway_tunnel_id") or "") == str(_col(row, "gateway_tunnel_id") or "")
                        and gw_port == int(_col(row, "gateway_port") or 0)
                        and bool(connection.get("frpc_ready"))
                    )
                    if not tunnel_matches:
                        gateway_blocked = True
                        gateway_status = "tunnel_starting"
                        gateway_error = "Menunggu FRPC pada runner membuat tunnel VPS Gateway."
                    elif bool(_cfg("GATEWAY_VERIFY_ENABLED", True)) and not gateway.probe_gateway_port(gw_port):
                        gateway_blocked = True
                        gateway_status = "verifying"
                        gateway_error = (
                            "Endpoint VPS Gateway belum terverifikasi dari panel; pemeriksaan diulang otomatis."
                        )
                if run_matches and connection.get("ready") and not gateway_blocked:
                    connection_ready = 1
                    ip = connection.get("ip") or ip
                    hostname = connection.get("hostname") or hostname
                    try:
                        port = int(connection.get("port") or current_app.config["RDP_PORT"])
                    except (TypeError, ValueError):
                        port = current_app.config["RDP_PORT"]
                    rdp_username = connection.get("username") or rdp_username
                    selected_duration = _col(row, "duration_minutes")
                    if selected_duration and not baselined:
                        # Baseline SATU KALI dari waktu "ready" versi runner
                        # (server GitHub, bukan jam browser): masa aktif penuh
                        # dihitung sejak RDP benar-benar siap, dibatasi keras
                        # oleh timeout job GitHub sejak run dibuat.
                        ready_started = db.parse_iso(connection.get("started_at")) or db.parse_iso(started_at)
                        if ready_started:
                            job_cap = int(_cfg("RDP_JOB_TIMEOUT_MINUTES", 360) or 360)
                            run_created = db.parse_iso(started_at) or ready_started
                            expires_at = db.iso(
                                min(
                                    ready_started + timedelta(minutes=int(selected_duration)),
                                    run_created + timedelta(minutes=job_cap),
                                )
                            )
                            started_at = db.iso(ready_started)
                            baselined = 1
                        else:
                            expires_at = connection.get("expires_at") or expires_at
                    else:
                        expires_at = connection.get("expires_at") or expires_at
                    metrics_update = _metrics_from_source(connection, row) or metrics_update
                    if session_mode == gateway.MODE_GATEWAY:
                        # Alamat tampil untuk gateway selalu IP publik VPS
                        # + port alokasi panel, bukan nilai dari runner.
                        if gateway.public_host():
                            ip = gateway.public_host()
                        port = int(_col(row, "gateway_port") or port)
                        gateway_status = "ready"
                        gateway_error = None
                    if _col(row, "persistent_enabled", 0) and connection.get("persistent_restored_files") is not None:
                        persistent_stats = {
                            "file_count": connection.get("persistent_restored_files"),
                            "size_bytes": connection.get("persistent_restored_bytes"),
                        }
                    # Runner baru melaporkan tahap restore sebelum Ready;
                    # catat sebagai status restore terakhir pengguna.
                    if (
                        connection.get("persistent_restore_enabled") is not None
                        and connection.get("persistent_restored_files") is not None
                    ):
                        restore_completed = True
                    phase = "ready" if status != "completed" else "finished"
        except (json.JSONDecodeError, ValueError, TypeError):
            connection_error = "connection.json tidak dapat dibaca."
        except GitHubError:
            connection_error = None

    # Snapshot resource berkala dari runner (metrics.json, throttle ~55 dtk
    # per pengguna): hanya untuk run yang sedang berjalan dan sudah ready.
    if metrics_update is None and status == "in_progress" and connection_ready and _metrics_due(int(row["user_id"])):
        try:
            raw_metrics = client.get_file_text(full_name, str(_cfg("RUNNER_METRICS_FILE", "metrics.json")))
            if raw_metrics:
                parsed_metrics = json.loads(raw_metrics)
                if str(parsed_metrics.get("run_id") or "") == str(row["run_id"]):
                    metrics_update = _metrics_from_source(parsed_metrics, row) or metrics_update
        except (json.JSONDecodeError, ValueError, TypeError, GitHubError):
            pass

    if status == "queued":
        phase = "workflow_queued"
    elif status == "completed":
        if connection_ready:
            phase = "finished"
        else:
            phase = "finished"
    elif phase not in {"ready", "configuring_rdp", "connecting_tailscale", "connecting_gateway", "windows_installing"}:
        phase = "workflow_running"

    db.execute(
        "UPDATE rdp_sessions SET status = ?, conclusion = ?, phase = ?, connection_ready = ?, "
        "ip = ?, hostname = ?, port = ?, rdp_username = ?, started_at = ?, expires_at = ?, "
        "finished_at = ?, error = ?, last_checked_at = ?, expiry_baselined = ?, "
        "gateway_status = ?, gateway_error = ?, "
        "runner_cpu_load_percent = ?, runner_cpu_count = ?, runner_ram_total_bytes = ?, "
        "runner_ram_free_bytes = ?, runner_disk_total_bytes = ?, runner_disk_free_bytes = ?, "
        "runner_metrics_at = ? WHERE id = ?",
        (
            status,
            conclusion,
            phase,
            connection_ready,
            ip,
            hostname,
            port,
            rdp_username,
            started_at,
            expires_at,
            finished_at,
            connection_error,
            db.iso(),
            baselined,
            gateway_status,
            gateway_error,
            metrics_update["cpu_load_percent"] if metrics_update else _col(row, "runner_cpu_load_percent"),
            metrics_update["cpu_count"] if metrics_update else _col(row, "runner_cpu_count"),
            metrics_update["ram_total_bytes"] if metrics_update else _col(row, "runner_ram_total_bytes"),
            metrics_update["ram_free_bytes"] if metrics_update else _col(row, "runner_ram_free_bytes"),
            metrics_update["disk_total_bytes"] if metrics_update else _col(row, "runner_disk_total_bytes"),
            metrics_update["disk_free_bytes"] if metrics_update else _col(row, "runner_disk_free_bytes"),
            metrics_update["metrics_at"] if metrics_update else _col(row, "runner_metrics_at"),
            row["id"],
        ),
    )
    if session_mode == gateway.MODE_GATEWAY:
        if status == "completed":
            # Workflow selesai/berhenti terkonfirmasi GitHub: tunnel pasti
            # mati bersama runner, alokasi port baru boleh dilepas.
            gateway.release_tunnel(int(row["id"]))
            agent_tokens.revoke_token(int(row["id"]))
        else:
            gateway.update_tunnel_expiry(int(row["id"]), expires_at)
            if gateway_status == "ready":
                gateway.set_gateway_status(int(row["id"]), "ready", tunnel_status="active")
    if persistent_stats:
        try:
            db.execute(
                "UPDATE rdp_configs SET persistent_file_count = ?, persistent_size_bytes = ?, "
                "persistent_last_sync_at = ?, persistent_updated_at = ? WHERE user_id = ?",
                (
                    int(persistent_stats.get("file_count") or 0),
                    int(persistent_stats.get("size_bytes") or 0),
                    db.iso(),
                    db.iso(),
                    row["user_id"],
                ),
            )
        except (TypeError, ValueError):
            pass
    if restore_completed:
        db.execute(
            "UPDATE rdp_configs SET backup_last_restore_at = ?, backup_last_restore_status = 'success' WHERE user_id = ?",
            (db.iso(), row["user_id"]),
        )


def _refresh_latest(user_id: int, force: bool = False) -> None:
    row = latest_session_row(user_id)
    if row is None:
        return
    if row["status"] == EXPIRED_STATUS:
        return
    if row["run_id"] is None:
        return
    if not force:
        last_checked = db.parse_iso(row["last_checked_at"])
        threshold = int(current_app.config["STATUS_REFRESH_SECONDS"])
        if last_checked and (db.utcnow() - last_checked).total_seconds() < threshold:
            return

    config = get_config(user_id)
    if config is None:
        return
    full_name = row["repo_full_name"] or f"{config['repo_owner']}/{config['repo_name']}"

    # Non-blocking: bila refresh lain sedang berjalan, lewati refresh ini
    # dan kirim state DB apa adanya. Lock yang memblokir membuat polling
    # dashboard menumpuk di belakang panggilan GitHub yang lambat sehingga
    # halaman tampak beku sampai refresh manual.
    if not _refresh_lock.acquire(blocking=False):
        return
    try:
        try:
            # Timeout pendek khusus jalur refresh status: polling dashboard
            # tidak boleh tertahan panggilan GitHub yang lambat.
            client = client_for_user(user_id, timeout=10)
            _sync_run_to_db(row, client, full_name)
        except GitHubError as exc:
            db.execute(
                "UPDATE rdp_sessions SET last_checked_at = ?, error = ? WHERE id = ?",
                (db.iso(), f"Gagal memperbarui status: {exc}"[:1000], row["id"]),
            )
        except Exception:
            current_app.logger.exception("Refresh sesi RDP gagal")
            db.execute(
                "UPDATE rdp_sessions SET last_checked_at = ? WHERE id = ?",
                (db.iso(), row["id"]),
            )
    finally:
        _refresh_lock.release()


def status_payload(user) -> dict[str, Any]:
    user_id = int(user["id"])
    # Sesi provisioning yang thread-nya mati (restart proses/timeout)
    # ditandai gagal di sini agar UI tidak menampilkan status macet.
    try:
        _prepare_stale_sessions(user_id)
    except Exception:
        current_app.logger.exception("Pembersihan sesi provisioning macet gagal")
    config = public_config(user_id)
    session_row = latest_session_row(user_id)
    if session_row and session_row["run_id"]:
        _refresh_latest(user_id)
        session_row = latest_session_row(user_id)
    session = public_session(session_row)
    phases = build_phases(session_row, config)
    activity = activity_items(user_id, limit=12)
    return {
        "ok": True,
        "resources": resources_payload(user_id),
        "user": {
            "login": user["login"],
            "name": user["name"],
            "avatar_url": user["avatar_url"],
        },
        "config": config,
        "session": session,
        "phases": phases,
        "activity": activity,
        "durations": allowed_durations_payload(),
        "default_duration_minutes": default_duration_minutes(user_id),
        "auto_run_duration_minutes": int(_cfg("AUTO_RUN_SESSION_MINUTES", AUTO_RUN_DURATION_MINUTES)),
        "gateway": gateway.gateway_payload(),
        "persistent": persistent_payload(user_id),
        "server_time": db.iso(),
    }


def build_phases(session_row, config: dict[str, Any]) -> list[dict[str, Any]]:
    session_mode = (
        gateway.normalize_mode(_col(session_row, "connection_mode", "tailscale"), "tailscale")
        if session_row is not None
        else gateway.normalize_mode(config.get("preferred_connection_mode"), "tailscale")
    )
    connection_label = "Koneksi VPS Gateway (FRP)" if session_mode == gateway.MODE_GATEWAY else "Koneksi Tailscale"
    definitions = [
        ("repository", "Repository GitHub siap"),
        ("workflow", "Workflow dijalankan"),
        ("windows", "Instalasi Windows"),
        ("rdp", "Konfigurasi Remote Desktop"),
        ("tailscale", connection_label),
        ("ready", "RDP siap digunakan"),
    ]
    if not config.get("configured"):
        return [{"key": key, "label": label, "state": "pending"} for key, label in definitions]
    if session_row is None:
        return [{"key": key, "label": label, "state": "pending"} for key, label in definitions]

    phase = session_row["phase"] or ""
    connection_ready = bool(session_row["connection_ready"])
    failed = bool(session_row["error"]) or (
        session_row["status"] == "completed" and session_row["conclusion"] in {"failure", "startup_failure"}
    )
    run_started = session_row["run_id"] is not None
    active = bool(session_row["status"] in ACTIVE_RUN_STATUSES and _session_is_active(session_row))
    done_ready = connection_ready

    states = {
        "repository": "done"
        if (run_started or config.get("setup_state") == "provisioned")
        else ("active" if session_row["status"] == PROVISIONING_STATUS else "pending"),
        "workflow": "done"
        if run_started
        else ("active" if phase in {"configuring_secrets", "dispatching"} else "pending"),
        "windows": "done"
        if done_ready
        else (
            "active"
            if run_started and phase in {"workflow_queued", "workflow_running", "windows_installing"}
            else "pending"
        ),
        "rdp": "done" if done_ready else ("active" if phase == "configuring_rdp" else "pending"),
        "tailscale": "done"
        if done_ready
        else ("active" if phase in {"connecting_tailscale", "connecting_gateway"} else "pending"),
        "ready": "done" if done_ready else ("active" if phase == "ready" else "pending"),
    }
    if failed:
        for key in ("windows", "rdp", "tailscale", "ready"):
            if states[key] in {"active", "pending"}:
                states[key] = "error"
                break
    if not active and session_row["status"] == "completed" and not failed:
        for key, _label in definitions:
            if key in {"repository", "workflow"} and not run_started:
                continue
            if key == "ready" and not done_ready:
                continue
            states[key] = "done"

    return [{"key": key, "label": label, "state": states[key]} for key, label in definitions]


def session_history(user_id: int, limit: int = 20) -> list[dict[str, Any]]:
    rows = db.query_all(
        "SELECT * FROM rdp_sessions WHERE user_id = ? ORDER BY id DESC LIMIT ?",
        (user_id, limit),
    )
    return [public_session(row) for row in rows]


def connection_payload(user, reveal: bool = False) -> dict[str, Any]:
    user_id = int(user["id"])
    row = latest_session_row(user_id)
    if row and row["run_id"]:
        _refresh_latest(user_id)
        row = latest_session_row(user_id)
    if row is None:
        return {
            "available": False,
            "active": False,
            "message": "Belum ada sesi RDP.",
        }
    active = _session_is_active(row) and bool(row["connection_ready"])
    expires = db.parse_iso(row["expires_at"])
    if expires and expires <= db.utcnow():
        active = False
    password = None
    if reveal and active and row["password_ciphertext"]:
        try:
            password = decrypt_text(row["password_ciphertext"])
        except Exception:
            password = None
    connection_active = bool(row["status"] in ACTIVE_RUN_STATUSES and active)
    return {
        "available": bool(row["connection_ready"]),
        "active": connection_active,
        "message": (
            "Sesi RDP aktif."
            if connection_active
            else "Sesi RDP tidak aktif. Informasi koneksi tetap ditampilkan untuk referensi."
        ),
        "run_id": row["run_id"],
        "ip": row["ip"],
        "hostname": row["hostname"],
        "port": row["port"],
        "username": row["rdp_username"],
        "password": password,
        "password_available": bool(password),
        "started_at": row["started_at"],
        "expires_at": row["expires_at"],
        "remaining_seconds": _remaining_seconds(row["expires_at"]) if active else 0,
        "status_label": _status_label(row, active),
        "workflow_url": row["workflow_url"],
        "connection_mode": gateway.normalize_mode(_col(row, "connection_mode", "tailscale"), "tailscale"),
        "gateway_host": gateway.public_host() or None,
        "gateway_port": _col(row, "gateway_port"),
        "gateway_status": _col(row, "gateway_status", "none") or "none",
        "gateway_error": _col(row, "gateway_error"),
        "endpoint": (
            f"{gateway.public_host()}:{_col(row, 'gateway_port')}"
            if _col(row, "connection_mode") == gateway.MODE_GATEWAY
            and gateway.public_host()
            and _col(row, "gateway_port")
            else (f"{row['ip']}:{row['port']}" if row["ip"] and row["port"] else None)
        ),
        "frpc_status": _col(row, "gateway_status", "none")
        if _col(row, "connection_mode") == gateway.MODE_GATEWAY
        else None,
        "frps_status": (
            "active"
            if _col(row, "gateway_status") == "ready"
            else (
                "verifying"
                if _col(row, "gateway_status") in {"allocated", "tunnel_starting", "verifying"}
                else _col(row, "gateway_status")
            )
        )
        if _col(row, "connection_mode") == gateway.MODE_GATEWAY
        else None,
        "rdp_endpoint_reachable": bool(connection_active),
    }


# ---------------------------------------------------------------------------
# Stop / restart
# ---------------------------------------------------------------------------
def stop_session(user, wait_seconds: int = 0) -> dict[str, Any]:
    user_id = int(user["id"])
    row = latest_session_row(user_id)
    if row is None:
        return {"ok": True, "active": False, "confirmed": True, "message": "Tidak ada sesi RDP yang berjalan."}
    if not _session_is_active(row) and row["status"] != PROVISIONING_STATUS:
        # STOP pada sesi yang sudah berakhir tetap harus membatalkan
        # auto-run yang tertunda (mis. sesi kedaluwarsa yang menunggu restart).
        if _col(row, "auto_run_enabled", 0) or _col(row, "auto_run_state") in {"pending", "armed", "restarting"}:
            db.execute(
                "UPDATE rdp_sessions SET auto_run_enabled = 0, auto_run_state = 'disabled', "
                "auto_run_next_at = NULL WHERE id = ?",
                (row["id"],),
            )
            db.add_activity(user_id, "Auto-run dinonaktifkan atas permintaan pengguna.", "warning", "session")
            security_audit(user_id, "auto_run_disabled_by_stop", f"session={row['id']}")
        gateway.release_tunnel(int(row["id"]))
        agent_tokens.revoke_token(int(row["id"]))
        return {
            "ok": True,
            "active": False,
            "confirmed": row["status"] in {"completed", "cancelled", EXPIRED_STATUS},
            "message": "Sesi RDP sudah tidak aktif.",
        }

    if row["status"] == PROVISIONING_STATUS or row["run_id"] is None:
        _oplog("RDP_STOP_REQUEST", user_id, int(row["id"]), run_id=row["run_id"], stage="provisioning")
        db.execute(
            "UPDATE rdp_sessions SET cancel_requested = 1, status = 'cancelling', "
            "auto_run_enabled = 0, auto_run_state = 'disabled', auto_run_next_at = NULL, "
            "phase = 'cancelling', progress_note = 'Permintaan penghentian diterima' WHERE id = ?",
            (row["id"],),
        )
        db.add_activity(user_id, "Permintaan penghentian provisioning dikirim.", "warning", "session")
        security_audit(user_id, "rdp_stop_requested", f"session={row['id']}")
        return {
            "ok": True,
            "active": True,
            "confirmed": False,
            "status": "cancelling",
            "message": "Provisioning sedang dihentikan. Status akan diperbarui setelah proses berhenti.",
        }

    config = get_config(user_id)
    if config is None:
        raise ConfigError("Konfigurasi repository tidak ditemukan.")
    full_name = row["repo_full_name"] or f"{config['repo_owner']}/{config['repo_name']}"
    # STOP manual selalu mematikan auto-run sesi ini lebih dulu, agar
    # kedaluwarsa/penyelesaian workflow setelah STOP tidak memicu restart.
    was_auto_run = bool(_col(row, "auto_run_enabled", 0)) or _col(row, "auto_run_state") in {
        "armed",
        "pending",
        "restarting",
    }
    db.execute(
        "UPDATE rdp_sessions SET cancel_requested = 1, auto_run_enabled = 0, "
        "auto_run_state = 'disabled', auto_run_next_at = NULL WHERE id = ?",
        (row["id"],),
    )
    if was_auto_run:
        db.add_activity(user_id, "Auto-run dinonaktifkan karena sesi dihentikan manual.", "warning", "session")
    client = client_for_user(user_id)
    _oplog("RDP_STOP_REQUEST", user_id, int(row["id"]), run_id=row["run_id"], repo=full_name)
    cancelled_requested = False
    try:
        client.cancel_run(full_name, int(row["run_id"]))
        cancelled_requested = True
    except GitHubError as exc:
        if exc.status not in (404, 409):
            raise

    confirmed = False
    deadline = time.time() + max(0, wait_seconds)
    while True:
        try:
            run = client.get_run(full_name, int(row["run_id"]))
        except GitHubError as exc:
            if exc.status == 404:
                # Run tidak ditemukan lagi di GitHub: sesi benar-benar sudah
                # tidak berjalan, jadi STOP terkonfirmasi dan baris sesi
                # ditandai selesai agar tidak terbaca aktif lagi.
                confirmed = True
                db.execute(
                    "UPDATE rdp_sessions SET status = 'completed', conclusion = 'cancelled', "
                    "finished_at = ?, last_checked_at = ? WHERE id = ?",
                    (db.iso(), db.iso(), row["id"]),
                )
            break
        if run.get("status") == "completed":
            confirmed = True
            break
        if time.time() >= deadline:
            break
        time.sleep(2)

    if confirmed:
        # GitHub mengonfirmasi workflow berhenti: FRPC pada runner pasti
        # mati, alokasi port gateway sesi ini aman dilepas.
        gateway.release_tunnel(int(row["id"]))
        agent_tokens.revoke_token(int(row["id"]))
    _refresh_latest(user_id, force=True)
    fresh = latest_session_row(user_id)
    db.add_activity(
        user_id,
        "Sesi RDP dihentikan dan dikonfirmasi GitHub."
        if confirmed
        else "Permintaan penghentian RDP dikirim; menunggu konfirmasi GitHub.",
        "success" if confirmed else "warning",
        "session",
    )
    _oplog("RDP_STOP_CONFIRMATION", user_id, int(row["id"]), run_id=row["run_id"], confirmed=confirmed)
    security_audit(user_id, "rdp_stop", f"run={row['run_id']} confirmed={confirmed}")
    return {
        "ok": True,
        "active": not confirmed,
        "confirmed": confirmed,
        "cancelled_requested": cancelled_requested,
        "status": fresh["status"] if fresh else "unknown",
        "conclusion": fresh["conclusion"] if fresh else None,
        "message": (
            "GitHub mengonfirmasi sesi RDP telah berhenti."
            if confirmed
            else "Permintaan penghentian dikirim. Panel menunggu konfirmasi GitHub sebelum menyatakan sesi berhenti."
        ),
    }


def restart_session(
    app,
    user,
    selection: dict[str, Any] | None = None,
) -> dict[str, Any]:
    user_id = int(user["id"])
    row = latest_session_row(user_id)
    _oplog(
        "RDP_RESTART_REQUEST",
        user_id,
        int(row["id"]) if row else None,
        active=bool(row and _session_is_active(row)),
    )
    if selection is None and row is not None:
        # Restart manual mewarisi pilihan sesi sebelumnya (ditangkap SEBELUM
        # stop menonaktifkan auto-run pada baris lama).
        duration = _col(row, "duration_minutes") or default_duration_minutes(user_id)
        selection = {
            "duration_minutes": int(duration),
            "auto_run_enabled": bool(_col(row, "auto_run_enabled", 0))
            and int(duration) == int(_cfg("AUTO_RUN_SESSION_MINUTES", AUTO_RUN_DURATION_MINUTES)),
            "persistent_enabled": bool(_col(row, "persistent_enabled", 0)),
            "connection_mode": gateway.normalize_mode(_col(row, "connection_mode", "tailscale"), "tailscale"),
        }
    if selection is not None and row is not None and not selection.get("connection_mode"):
        # Restart dengan pilihan eksplisit tetap mewarisi metode sesi lama
        # bila klien tidak mengirim metode (perilaku lama dipertahankan).
        selection = {
            **dict(selection),
            "connection_mode": gateway.normalize_mode(_col(row, "connection_mode", "tailscale"), "tailscale"),
        }
    if row and _session_is_active(row):
        stop_result = stop_session(user, wait_seconds=20)
        if not stop_result.get("confirmed"):
            _oplog("RDP_OPERATION_FAILED", user_id, int(row["id"]), stage="restart", reason="stop_unconfirmed")
            raise ActiveSessionError(
                "Sesi sebelumnya belum berhenti menurut GitHub. Tunggu sampai status berhenti, lalu coba restart lagi."
            )
    return start_session(
        app,
        user,
        selection,
        parent_session_id=int(row["id"]) if row else None,
        restart_attempt=0,
    )


# ---------------------------------------------------------------------------
# Kedaluwarsa sesi & auto-run (scheduler backend)
# ---------------------------------------------------------------------------
def _mark_session_expired(row, *, from_completed: bool = False) -> bool:
    """Transisi atomik sesi aktif/selesai -> expired. True bila klaim berhasil.

    Klaim memakai status awal pada WHERE sehingga dua worker (multi-proses
    Gunicorn) tidak dapat memproses sesi yang sama dua kali.
    """
    now = db.iso()
    was_auto = bool(_col(row, "auto_run_enabled", 0))
    cursor = db.execute(
        "UPDATE rdp_sessions SET status = ?, phase = 'expired', "
        "progress_note = 'Masa aktif sesi berakhir (waktu server)', finished_at = ?, "
        "auto_run_state = CASE WHEN auto_run_enabled = 1 THEN 'pending' ELSE auto_run_state END, "
        "auto_run_next_at = CASE WHEN auto_run_enabled = 1 THEN ? ELSE auto_run_next_at END "
        "WHERE id = ? AND status = ?",
        (EXPIRED_STATUS, now, now, row["id"], row["status"]),
    )
    if not cursor.rowcount:
        return False
    gateway.release_tunnel(int(row["id"]))
    agent_tokens.revoke_token(int(row["id"]))
    user_id = int(row["user_id"])
    suffix = " Auto-run akan menjalankan sesi baru." if was_auto else ""
    db.add_activity(user_id, f"Sesi RDP kedaluwarsa dan dihentikan otomatis.{suffix}", "warning", "session")
    security_audit(user_id, "rdp_session_expired", f"session={row['id']} from={row['status']}")
    _oplog("RDP_SESSION_EXPIRED", user_id, int(row["id"]), auto_run=was_auto)
    return True


def _cancel_run_best_effort(row) -> None:
    if not row["run_id"]:
        return
    config = get_config(int(row["user_id"]))
    if config is None:
        return
    full_name = row["repo_full_name"] or f"{config['repo_owner']}/{config['repo_name']}"
    try:
        client_for_user(int(row["user_id"])).cancel_run(full_name, int(row["run_id"]))
    except Exception:
        # Kedaluwarsa lokal tetap final; konfirmasi berhenti diperiksa ulang
        # secara ketat sebelum auto-run boleh memulai sesi baru.
        current_app.logger.warning("Cancel run kedaluwarsa gagal untuk sesi %s", row["id"])


def expire_due_sessions() -> list[int]:
    """Tandai sesi yang melewati expires_at (waktu server) sebagai expired.

    Dipanggil scheduler backend setiap interval. Sesi yang belum ter-baseline
    (koneksi belum pernah tersinkron) diberi tenggat tambahan agar sinkronisasi
    berkesempatan meng-baseline dari waktu ready runner sebelum dinyatakan
    kedaluwarsa.
    """
    processed: list[int] = []
    now = db.utcnow()
    placeholders = ", ".join("?" for _ in ACTIVE_RUN_STATUSES)
    rows = db.query_all(
        "SELECT * FROM rdp_sessions WHERE status IN "
        f"({placeholders}) AND expires_at IS NOT NULL AND expires_at <= ? ORDER BY id",
        (*sorted(ACTIVE_RUN_STATUSES), db.iso(now)),
    )
    for row in rows:
        user_id = int(row["user_id"])
        # Beri kesempatan sync/baseline sebelum klaim kedaluwarsa.
        try:
            _refresh_latest(user_id, force=True)
        except Exception:
            current_app.logger.exception("Refresh sebelum kedaluwarsa gagal user=%s", user_id)
        fresh = db.query_one("SELECT * FROM rdp_sessions WHERE id = ?", (row["id"],))
        if fresh is None or fresh["status"] not in ACTIVE_RUN_STATUSES:
            continue
        expires = db.parse_iso(fresh["expires_at"])
        if expires is None or expires > db.utcnow():
            continue
        unbaselined = not int(_col(fresh, "expiry_baselined", 0) or 0) and not fresh["connection_ready"]
        if unbaselined and _col(fresh, "duration_minutes") and (db.utcnow() - expires) < timedelta(minutes=5):
            continue
        if _mark_session_expired(fresh):
            _cancel_run_best_effort(fresh)
            processed.append(int(fresh["id"]))

    # Workflow SELESAI TEPAT saat masa aktif habis (loop runner berakhir
    # sendiri / job timeout 360): baris berstatus completed dengan auto-run
    # armed dan bukan hasil STOP manual juga dipromosikan ke expired agar
    # rantainya berlanjut. STOP manual menandai cancel_requested=1 dan
    # menonaktifkan auto-run, sehingga tidak masuk jalur ini.
    rows = db.query_all(
        "SELECT * FROM rdp_sessions WHERE status = 'completed' AND auto_run_enabled = 1 "
        "AND auto_run_state = 'armed' AND cancel_requested = 0 "
        "AND (conclusion IS NULL OR conclusion != 'cancelled') "
        "AND expires_at IS NOT NULL AND expires_at <= ? ORDER BY id",
        (db.iso(now),),
    )
    for row in rows:
        if _mark_session_expired(row, from_completed=True):
            processed.append(int(row["id"]))
    gateway.release_stale_tunnels()
    return processed


def _confirm_run_stopped(user_id: int, row) -> bool:
    """True bila run GitHub sesi lama terkonfirmasi completed/404."""
    if not row["run_id"]:
        return True
    config = get_config(user_id)
    if config is None:
        raise _AutoRunFatal("Konfigurasi repository tidak ditemukan.")
    full_name = row["repo_full_name"] or f"{config['repo_owner']}/{config['repo_name']}"
    client = client_for_user(user_id)
    timeout = int(_cfg("AUTO_RUN_STOP_TIMEOUT_SECONDS", 90) or 90)
    poll = float(_cfg("AUTO_RUN_STOP_POLL_SECONDS", 3) or 3)

    def run_status() -> str | None:
        try:
            return client.get_run(full_name, int(row["run_id"])).get("status")
        except GitHubError as exc:
            if exc.status == 404:
                return "completed"
            raise

    if run_status() == "completed":
        return True
    try:
        client.cancel_run(full_name, int(row["run_id"]))
    except GitHubError as exc:
        if exc.status not in (404, 409):
            raise
    deadline = time.time() + max(0, timeout)
    while True:
        if run_status() == "completed":
            return True
        if time.time() >= deadline:
            return False
        if poll > 0:
            time.sleep(poll)


def _auto_run_fail(row, message: str, attempts: int, *, fatal: bool = False) -> None:
    user_id = int(row["user_id"])
    max_attempts = int(_cfg("AUTO_RUN_MAX_ATTEMPTS", 3) or 3)
    if fatal or attempts >= max_attempts:
        db.execute(
            "UPDATE rdp_sessions SET auto_run_state = 'failed', auto_run_last_error = ?, "
            "auto_run_attempts = ?, auto_run_next_at = NULL WHERE id = ?",
            (message[:1000], attempts, row["id"]),
        )
        db.add_activity(
            user_id,
            f"Auto-run gagal dan dihentikan: {message[:300]}",
            "error",
            "session",
        )
        security_audit(user_id, "rdp_auto_run_failed", f"session={row['id']} error={message[:200]}")
        _oplog("RDP_AUTO_RUN_FAILED", user_id, int(row["id"]), attempts=attempts)
        return
    backoff = int(_cfg("AUTO_RUN_RETRY_BACKOFF_SECONDS", 60) or 60)
    next_at = db.iso(db.utcnow() + timedelta(seconds=backoff * attempts))
    db.execute(
        "UPDATE rdp_sessions SET auto_run_state = 'pending', auto_run_last_error = ?, "
        "auto_run_attempts = ?, auto_run_next_at = ? WHERE id = ?",
        (message[:1000], attempts, next_at, row["id"]),
    )
    db.add_activity(
        user_id,
        f"Auto-run menunggu percobaan ulang ({attempts}/{max_attempts}): {message[:250]}",
        "warning",
        "session",
    )


def run_auto_run_due(app) -> list[int]:
    """Jalankan restart otomatis untuk sesi 6 jam yang sudah kedaluwarsa.

    Idempotensi: klaim atomik pending -> restarting. Sesi baru hanya dibuat
    SETELAH run lama terkonfirmasi berhenti di GitHub, sehingga tidak pernah
    ada dua proses RDP aktif untuk satu pengguna (juga dijaga partial unique
    index satu sesi aktif per pengguna di database).
    """
    started: list[int] = []
    now_iso = db.iso()
    rows = db.query_all(
        "SELECT * FROM rdp_sessions WHERE auto_run_enabled = 1 AND auto_run_state = 'pending' "
        "AND (auto_run_next_at IS NULL OR auto_run_next_at <= ?) ORDER BY id",
        (now_iso,),
    )
    for row in rows:
        cursor = db.execute(
            "UPDATE rdp_sessions SET auto_run_state = 'restarting' WHERE id = ? AND auto_run_state = 'pending'",
            (row["id"],),
        )
        if not cursor.rowcount:
            continue  # worker lain sudah mengklaim
        user_id = int(row["user_id"])
        attempts = int(_col(row, "auto_run_attempts", 0) or 0) + 1
        try:
            user = db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
            if user is None or str(_col(user, "status", "active") or "active").lower() == "banned":
                raise _AutoRunFatal("Akun tidak ditemukan atau dibanned; auto-run dihentikan.")
            max_restarts = int(_cfg("AUTO_RUN_MAX_RESTARTS", 24) or 0)
            chain = int(_col(row, "restart_attempt", 0) or 0)
            if max_restarts > 0 and chain >= max_restarts:
                raise _AutoRunFatal(
                    f"Batas rantai auto-run ({max_restarts}x restart otomatis) tercapai. "
                    "Mulai sesi baru secara manual untuk melanjutkan."
                )
            missing = missing_configuration(user_id)
            if missing:
                labels = ", ".join(item["label"] for item in missing)
                raise ConfigError(f"Konfigurasi auto-run belum lengkap: {labels}")
            if not _confirm_run_stopped(user_id, row):
                raise ConfigError("Sesi sebelumnya belum berhenti menurut GitHub; restart ditunda.")
            config = get_config(user_id)
            new_session = start_session(
                app,
                user,
                {
                    "duration_minutes": int(_cfg("AUTO_RUN_SESSION_MINUTES", AUTO_RUN_DURATION_MINUTES)),
                    "auto_run_enabled": True,
                    "persistent_enabled": bool(_col(config, "persistent_enabled", 0)),
                    "connection_mode": gateway.normalize_mode(_col(row, "connection_mode", "tailscale"), "tailscale"),
                },
                parent_session_id=int(row["id"]),
                restart_attempt=chain + 1,
            )
            db.execute(
                "UPDATE rdp_sessions SET auto_run_state = 'completed', auto_run_last_error = NULL, "
                "auto_run_next_at = NULL WHERE id = ?",
                (row["id"],),
            )
            db.add_activity(
                user_id,
                f"Auto-run: sesi RDP baru dimulai (restart ke-{chain + 1}).",
                "success",
                "session",
            )
            security_audit(
                user_id, "rdp_auto_run_started", f"from_session={row['id']} new_session={new_session.get('id')}"
            )
            _oplog("RDP_AUTO_RUN_STARTED", user_id, int(row["id"]), new_session=new_session.get("id"))
            started.append(int(new_session["id"]))
        except _AutoRunFatal as exc:
            _auto_run_fail(row, str(exc), attempts, fatal=True)
        except ActiveSessionError as exc:
            _auto_run_fail(row, str(exc), attempts)
        except (ConfigError, GitHubError, EncryptionError) as exc:
            _auto_run_fail(row, str(exc), attempts)
        except Exception:
            current_app.logger.exception("Auto-run gagal tak terduga sesi=%s", row["id"])
            _auto_run_fail(row, "Terjadi kesalahan internal saat auto-run. Periksa log server.", attempts)
    return started


# ---------------------------------------------------------------------------
# Log
# ---------------------------------------------------------------------------
def _redact(text: str, user_id: int, extra_password: str | None = None) -> str:
    cleaned = text
    for pattern in SENSITIVE_PATTERNS:
        cleaned = pattern.sub("[redacted]", cleaned)
    secrets_to_hide: list[str] = []
    if extra_password:
        secrets_to_hide.append(extra_password)
    for kind in ("tailscale", "github_pat", "github_oauth"):
        row = _credential_row(user_id, kind)
        if row:
            try:
                secrets_to_hide.append(decrypt_text(row["ciphertext"]))
            except Exception:
                continue
    config = get_config(user_id)
    if config:
        try:
            secrets_to_hide.append(decrypt_text(config["password_ciphertext"]))
        except Exception:
            pass
    frp_token = str(_cfg("FRP_TOKEN", "") or "")
    if frp_token:
        secrets_to_hide.append(frp_token)
    try:
        latest = latest_session_row(user_id)
        if latest is not None:
            tunnel_token = gateway.session_tunnel_token(int(latest["id"]))
            if tunnel_token:
                secrets_to_hide.append(tunnel_token)
    except Exception:
        pass
    for secret in secrets_to_hide:
        if secret and len(secret) >= 6:
            cleaned = cleaned.replace(secret, "[redacted]")
    return cleaned


def _phase_from_logs(text: str) -> str | None:
    markers = [
        ("Desktop is live", "ready"),
        ("CONNECTION READY", "ready"),
        ("Publishing connection details", "ready"),
        ("Starting FRPC tunnel", "connecting_gateway"),
        ("FRPC tunnel", "connecting_gateway"),
        ("Joining your Tailscale network", "connecting_tailscale"),
        ("Turning on Remote Desktop", "configuring_rdp"),
        ("Creating the desktop account", "configuring_rdp"),
        ("Checking the Kochengsdex prerequisites", "windows_installing"),
        ("session preflight", "windows_installing"),
    ]
    best: tuple[int, str] | None = None
    for marker, phase in markers:
        position = text.rfind(marker)
        if position >= 0 and (best is None or position > best[0]):
            best = (position, phase)
    return best[1] if best else None


def _phase_rank(phase: str) -> int:
    try:
        return PHASE_ORDER.index(phase)
    except ValueError:
        return -1


def _paginate_lines(lines: list[str], offset: int | None, limit: int | None) -> tuple[list[str], int]:
    """Irisan log berdasarkan offset absolut (0-based) bila diminta klien.

    Tanpa offset/limit perilaku lama dipertahankan persis: ekor log
    sebanyak MAX_LOG_LINES. Mengembalikan (baris terpilih, start_index).
    """
    if offset is None:
        return lines, 0
    start = min(max(0, offset), len(lines))
    end = len(lines) if limit is None else min(len(lines), start + max(0, limit))
    return lines[start:end], start


def get_logs(user, offset: int | None = None, limit: int | None = None) -> dict[str, Any]:
    user_id = int(user["id"])
    row = latest_session_row(user_id)
    if row is None:
        return {"ok": True, "available": False, "lines": [], "message": "Belum ada sesi RDP."}
    if row["run_id"] is None:
        return {
            "ok": True,
            "available": False,
            "lines": [],
            "phase": row["phase"],
            "message": "Workflow belum dijalankan. Log akan tersedia setelah runner mulai.",
        }

    config = get_config(user_id)
    if config is None:
        return {"ok": True, "available": False, "lines": [], "message": "Konfigurasi tidak ditemukan."}
    full_name = row["repo_full_name"] or f"{config['repo_owner']}/{config['repo_name']}"
    run_id = int(row["run_id"])
    cache_key = f"{full_name}:{run_id}"
    now = time.time()

    # Cache hanya berlaku untuk run yang sudah selesai. Selama run masih
    # berjalan, payload lama (termasuk snapshot live-steps) tidak boleh
    # disajikan ulang dari cache: polling 5 detik dari browser harus
    # selalu mendapat progres terbaru, bukan salinan sampai 10 detik lalu.
    run_active = (row["status"] or "") != "completed"
    with _log_cache_lock:
        cached = _log_cache.get(cache_key)
        if (
            cached
            and not run_active
            and offset is None
            and now - cached[0] < int(current_app.config["LOG_CACHE_SECONDS"])
        ):
            return cached[1]

    try:
        client = client_for_user(user_id, timeout=15)
        archive = client.download_run_logs(full_name, run_id)
    except EncryptionError:
        return {
            "ok": True,
            "available": False,
            "lines": [],
            "phase": row["phase"],
            "message": "Kredensial GitHub tidak dapat dibuka. Login ulang atau simpan token baru di Settings.",
        }
    except GitHubError as exc:
        payload = None
        if exc.status in (404, 410):
            # Arsip log belum tersedia selama run berjalan; tampilkan
            # progres job/step langsung dari API sebagai log hidup.
            try:
                jobs = client.get_run_jobs(full_name, run_id)
            except Exception:
                jobs = []
            if jobs:
                lines = []
                for job in jobs:
                    lines.append(f"==> Job {job.get('name') or 'desktop'} [{job.get('status') or '-'}]")
                    for step in job.get("steps") or []:
                        conclusion = f" ({step.get('conclusion')})" if step.get("conclusion") else ""
                        lines.append(f"    - {step.get('name') or '-'} [{step.get('status') or '-'}{conclusion}]")
                total_lines = len(lines)
                selected, start_index = _paginate_lines(lines, offset, limit)
                payload = {
                    "ok": True,
                    "available": True,
                    "lines": selected,
                    "line_count": total_lines,
                    "total_lines": total_lines,
                    "start_index": start_index,
                    "truncated": False,
                    "phase": row["phase"],
                    "run_id": run_id,
                    "live_steps": True,
                }
        if payload is None:
            payload = {
                "ok": True,
                "available": False,
                "lines": [],
                "phase": row["phase"],
                "message": str(exc),
            }
        with _log_cache_lock:
            _log_cache[cache_key] = (now, payload)
        return payload
    except Exception:
        current_app.logger.exception("Gagal mengunduh log workflow")
        return {
            "ok": True,
            "available": False,
            "lines": [],
            "phase": row["phase"],
            "message": "Log workflow tidak dapat diunduh saat ini.",
        }

    full_text_parts: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            for name in sorted(bundle.namelist()):
                if not name.endswith(".txt"):
                    continue
                try:
                    with bundle.open(name) as handle:
                        content = handle.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
                except (KeyError, OSError):
                    continue
                full_text_parts.append(content)
    except zipfile.BadZipFile:
        return {
            "ok": True,
            "available": False,
            "lines": [],
            "phase": row["phase"],
            "message": "Log workflow tidak valid.",
        }

    # Jangan pernah mengirim kredensial ke browser, termasuk lewat log workflow.
    full_text = _redact("\n".join(full_text_parts)[-4_000_000:], user_id)
    lines = [line.rstrip() for line in full_text.splitlines()]
    detected_phase = _phase_from_logs(full_text)
    if detected_phase:
        current_phase = row["phase"] or ""
        target = "finished" if detected_phase == "active" and row["status"] == "completed" else detected_phase
        if target == "active":
            target = "ready"
        if _phase_rank(target) > _phase_rank(current_phase):
            db.execute(
                "UPDATE rdp_sessions SET phase = ? WHERE id = ?",
                (target, row["id"]),
            )

    max_lines = int(current_app.config["MAX_LOG_LINES"])
    if offset is None:
        tail = lines[-max_lines:] if len(lines) > max_lines else lines
        payload = {
            "ok": True,
            "available": True,
            "lines": tail,
            "line_count": len(lines),
            "total_lines": len(lines),
            "start_index": len(lines) - len(tail),
            "truncated": len(lines) > len(tail),
            "phase": detected_phase or row["phase"],
            "run_id": run_id,
        }
        with _log_cache_lock:
            if len(_log_cache) > 50:
                _log_cache.clear()
            _log_cache[cache_key] = (now, payload)
        return payload

    # Jalur pagination (?offset=&limit=): irisan disengaja dari klien untuk
    # melihat log awal yang tidak termasuk ekor default. Payload irisan
    # tidak ditulis ke cache kanonis agar request default berikutnya
    # tetap menerima ekor log seperti semula.
    selected, start_index = _paginate_lines(lines, offset, limit)
    return {
        "ok": True,
        "available": True,
        "lines": selected,
        "line_count": len(lines),
        "total_lines": len(lines),
        "start_index": start_index,
        "truncated": False,
        "phase": detected_phase or row["phase"],
        "run_id": run_id,
    }


# ---------------------------------------------------------------------------
# Repository overview & pembersihan
# ---------------------------------------------------------------------------
def repository_overview(user_id: int, force: bool = False) -> dict[str, Any]:
    now = time.time()
    cached = _repo_cache.get(user_id)
    if cached and not force and now - cached[0] < 15:
        return cached[1]

    config = get_config(user_id)
    if config is None:
        return {"configured": False}
    full_name = f"{config['repo_owner']}/{config['repo_name']}"
    payload: dict[str, Any] = {
        "configured": True,
        "full_name": full_name,
        "name": config["repo_name"],
        "owner": config["repo_owner"],
        "visibility": config["repo_visibility"],
        "repo_url": config["repo_url"],
        "html_url": config["repo_url"],
        "actions_url": f"https://github.com/{full_name}/actions",
        "workflow_file": current_app.config["RDP_WORKFLOW_FILE"],
        "runs": [],
        "workflows": [],
        "error": None,
    }
    try:
        token, _source = resolve_github_token(user_id)
        api_url = current_app.config["GITHUB_API_URL"]
        workflow_file = current_app.config["RDP_WORKFLOW_FILE"]

        def make_client() -> GitHubClient:
            # Timeout pendek khusus jalur baca: overview tidak boleh
            # menggantung halaman selama timeout default provisioning.
            return GitHubClient(token, api_url=api_url, timeout=10)

        repo = make_client().get_repository(full_name)
        payload.update(
            {
                "full_name": repo.get("full_name"),
                "name": repo.get("name"),
                "owner": (repo.get("owner") or {}).get("login"),
                "visibility": "public" if not repo.get("private") else "private",
                "repo_url": repo.get("html_url"),
                "html_url": repo.get("html_url"),
                "actions_url": f"{repo.get('html_url')}/actions",
                "default_branch": repo.get("default_branch"),
                "updated_at": repo.get("updated_at"),
                "pushed_at": repo.get("pushed_at"),
                "size_kb": repo.get("size"),
                "description": repo.get("description"),
            }
        )

        def fetch_workflows():
            return make_client().list_workflows(full_name)

        def fetch_runs():
            return make_client().list_workflow_runs(full_name, workflow_file, per_page=15)

        # Workflows & runs diambil paralel: waktu tunggu overview adalah
        # maksimum satu panggilan lambat, bukan jumlah semuanya.
        with ThreadPoolExecutor(max_workers=2) as pool:
            workflows_future = pool.submit(fetch_workflows)
            runs_future = pool.submit(fetch_runs)
            try:
                workflows = workflows_future.result()
                payload["workflows"] = [
                    {
                        "name": item.get("name"),
                        "path": item.get("path"),
                        "state": item.get("state"),
                        "html_url": item.get("html_url"),
                    }
                    for item in workflows
                ]
            except Exception:
                payload["workflows"] = []
            try:
                runs = runs_future.result()
                payload["runs"] = [
                    {
                        "id": run.get("id"),
                        "status": run.get("status"),
                        "conclusion": run.get("conclusion"),
                        "event": run.get("event"),
                        "created_at": run.get("created_at"),
                        "updated_at": run.get("updated_at"),
                        "html_url": run.get("html_url"),
                        "display_title": run.get("display_title") or run.get("name"),
                    }
                    for run in runs
                ]
            except GitHubError as exc:
                payload["runs_error"] = str(exc)
            except Exception:
                payload["runs_error"] = "Gagal membaca riwayat workflow."
    except GitHubError as exc:
        payload["error"] = str(exc)
    except Exception:
        current_app.logger.exception("Gagal membaca repository overview")
        payload["error"] = "Gagal membaca informasi repository dari GitHub."

    _repo_cache[user_id] = (now, payload)
    return payload


def delete_configuration(user_id: int, delete_repository: bool = False) -> dict[str, Any]:
    config = get_config(user_id)
    if config is None:
        return {"ok": True, "message": "Konfigurasi sudah tidak ada."}
    active = _active_session_for(user_id)
    if active:
        raise ActiveSessionError("Hentikan sesi RDP terlebih dahulu sebelum menghapus konfigurasi.")

    repo_deleted = False
    if delete_repository:
        full_name = f"{config['repo_owner']}/{config['repo_name']}"
        client = client_for_user(user_id)
        try:
            repo = client.get_repository(full_name)
            owner = (repo.get("owner") or {}).get("login", "")
            user = db.query_one("SELECT login FROM users WHERE id = ?", (user_id,))
            if user and owner.lower() == user["login"].lower():
                client.delete_repository(full_name)
                repo_deleted = True
        except GitHubError as exc:
            if exc.status != 404:
                raise

    db.execute(
        "DELETE FROM credentials WHERE user_id = ? AND kind IN ('tailscale', 'github_pat')",
        (user_id,),
    )
    db.execute("DELETE FROM rdp_configs WHERE user_id = ?", (user_id,))
    for tunnel_row in db.query_all("SELECT session_id FROM gateway_tunnels WHERE user_id = ?", (user_id,)):
        gateway.release_tunnel(int(tunnel_row["session_id"]))
    db.execute("DELETE FROM rdp_sessions WHERE user_id = ?", (user_id,))
    db.add_activity(
        user_id,
        "Konfigurasi RDP dihapus" + (" beserta repository GitHub." if repo_deleted else "."),
        "warning",
        "config",
    )
    security_audit(user_id, "rdp_config_deleted", f"repo_deleted={repo_deleted}")
    _repo_cache.pop(user_id, None)
    return {
        "ok": True,
        "repo_deleted": repo_deleted,
        "message": "Konfigurasi dan kredensial RDP telah dihapus.",
    }
