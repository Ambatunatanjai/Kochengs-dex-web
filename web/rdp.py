"""Orkestrasi RDP: konfigurasi, provisioning repository, workflow, monitoring."""

from __future__ import annotations

import io
import json
import re
import sqlite3
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from typing import Any

from flask import current_app

from . import db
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
    "ready",
    "finished",
]

_worker_lock = threading.Lock()
_active_workers: set[int] = set()
_refresh_lock = threading.Lock()
_repo_cache: dict[int, tuple[float, dict[str, Any]]] = {}
_log_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_log_cache_lock = threading.Lock()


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


def missing_configuration(user_id: int) -> list[dict[str, Any]]:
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
    tailscale_row = _credential_row(user_id, "tailscale")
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

    config = get_config(user_id)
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
    elif not _credential_row(user_id, "tailscale"):
        raise ConfigError("Tailscale auth key wajib diisi.")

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
            "password_generated = ?, session_minutes = ?, updated_at = ? WHERE user_id = ?",
            (
                repo_name,
                visibility,
                repo_url,
                setup_state,
                rdp_username,
                ciphertext,
                generated,
                minutes,
                now,
                user_id,
            ),
        )
    else:
        db.execute(
            "INSERT INTO rdp_configs (user_id, repo_owner, repo_name, repo_visibility, repo_url, "
            "setup_state, rdp_username, password_ciphertext, password_generated, session_minutes, "
            "created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
    }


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
            "template_version": 1,
            "installed_at": db.iso(),
        },
        indent=2,
    ).encode("utf-8")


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
    if not managed and not created:
        size = int(repo.get("size") or 0)
        if size > 0:
            raise ConfigError(
                f"Repository '{full_name}' sudah ada dan berisi file lain. "
                "Pilih nama repository berbeda agar file Anda tidak tertimpa."
            )

    needs_upload = created or force_upload or config["setup_state"] != "provisioned"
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

        tailscale_row = _credential_row(user_id, "tailscale")
        if tailscale_row is None:
            raise ConfigError("Tailscale auth key belum disimpan.")
        tailscale_key = decrypt_text(tailscale_row["ciphertext"])
        password = decrypt_text(config["password_ciphertext"])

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
            _set_progress(session_id, "cancelled", "Provisioning dibatalkan", "cancelled")
            db.execute(
                "UPDATE rdp_sessions SET conclusion = 'cancelled', finished_at = ? WHERE id = ?",
                (db.iso(), session_id),
            )
            db.add_activity(user_id, "Provisioning dibatalkan sebelum workflow dijalankan.", "warning", "provisioning")
            return

        _set_progress(session_id, "configuring_secrets", "Mengatur GitHub Actions secrets")
        client.set_secret(full_name, "TS_AUTHKEY", tailscale_key)
        client.set_secret(full_name, "RDP_USER", config["rdp_username"])
        client.set_secret(full_name, "RDP_PASSWORD", password)
        client.set_secret(full_name, "SESSION_MINUTES", str(config["session_minutes"]))
        client.set_actions_workflow_permissions(full_name)
        db.add_activity(
            user_id,
            "GitHub Actions secrets (TS_AUTHKEY, RDP_USER, RDP_PASSWORD, SESSION_MINUTES) dikonfigurasi.",
            "success",
            "repository",
        )

        if _cancel_requested(session_id):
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
        db.execute(
            "UPDATE rdp_sessions SET run_id = ?, repo_full_name = ?, status = ?, phase = ?, progress_note = ?, "
            "workflow_url = ?, started_at = ?, last_checked_at = ?, "
            "password_ciphertext = ? WHERE id = ?",
            (
                run_id,
                full_name,
                run_status,
                "workflow_queued",
                "Workflow RDP dijalankan, menunggu runner",
                workflow_url,
                run.get("created_at") or db.iso(),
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


def start_session(app, user) -> dict[str, Any]:
    user_id = int(user["id"])
    missing = missing_configuration(user_id)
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

    try:
        cursor = db.execute(
            "INSERT INTO rdp_sessions (user_id, status, phase, progress_note, started_at, "
            "password_ciphertext, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                user_id,
                PROVISIONING_STATUS,
                "validating",
                "Memulai provisioning RDP",
                db.iso(),
                config["password_ciphertext"],
                db.iso(),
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

    db.add_activity(user_id, "START RDP diminta.", "info", "session")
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


def public_session(row) -> dict[str, Any] | None:
    if row is None:
        return None
    active = _session_is_active(row)
    expires_seconds = _remaining_seconds(row["expires_at"])
    if row["connection_ready"] and expires_seconds <= 0:
        active = False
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
        "error": row["error"],
        "created_at": row["created_at"],
    }


def latest_session_row(user_id: int):
    return db.query_one(
        "SELECT * FROM rdp_sessions WHERE user_id = ? ORDER BY id DESC LIMIT 1",
        (user_id,),
    )


def _sync_run_to_db(row, client: GitHubClient, full_name: str) -> None:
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
    # connection.json hanya perlu diambil sampai sesi dinyatakan siap;
    # setelah itu salinan di DB yang dipakai agar refresh status ringan.
    if status in {"in_progress", "completed"} and not connection_ready:
        try:
            raw = client.get_file_text(full_name, current_app.config["CONNECTION_FILE"])
            if raw:
                connection = json.loads(raw)
                run_matches = str(connection.get("run_id") or "") == str(row["run_id"])
                if run_matches and connection.get("ready"):
                    connection_ready = 1
                    ip = connection.get("ip") or ip
                    hostname = connection.get("hostname") or hostname
                    try:
                        port = int(connection.get("port") or current_app.config["RDP_PORT"])
                    except (TypeError, ValueError):
                        port = current_app.config["RDP_PORT"]
                    rdp_username = connection.get("username") or rdp_username
                    expires_at = connection.get("expires_at") or expires_at
                    phase = "ready" if status != "completed" else "finished"
        except (json.JSONDecodeError, ValueError, TypeError):
            connection_error = "connection.json tidak dapat dibaca."
        except GitHubError:
            connection_error = None

    if status == "queued":
        phase = "workflow_queued"
    elif status == "completed":
        if connection_ready:
            phase = "finished"
        else:
            phase = "finished"
    elif phase not in {"ready", "configuring_rdp", "connecting_tailscale", "windows_installing"}:
        phase = "workflow_running"

    db.execute(
        "UPDATE rdp_sessions SET status = ?, conclusion = ?, phase = ?, connection_ready = ?, "
        "ip = ?, hostname = ?, port = ?, rdp_username = ?, started_at = ?, expires_at = ?, "
        "finished_at = ?, error = ?, last_checked_at = ? WHERE id = ?",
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
            row["id"],
        ),
    )


def _refresh_latest(user_id: int, force: bool = False) -> None:
    row = latest_session_row(user_id)
    if row is None:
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
    activity = [
        dict(row)
        for row in db.query_all(
            "SELECT id, level, source, message, created_at FROM activity_logs WHERE user_id = ? ORDER BY id DESC LIMIT 12",
            (user_id,),
        )
    ]
    return {
        "ok": True,
        "user": {
            "login": user["login"],
            "name": user["name"],
            "avatar_url": user["avatar_url"],
        },
        "config": config,
        "session": session,
        "phases": phases,
        "activity": activity,
        "server_time": db.iso(),
    }


def build_phases(session_row, config: dict[str, Any]) -> list[dict[str, Any]]:
    definitions = [
        ("repository", "Repository GitHub siap"),
        ("workflow", "Workflow dijalankan"),
        ("windows", "Instalasi Windows"),
        ("rdp", "Konfigurasi Remote Desktop"),
        ("tailscale", "Koneksi Tailscale"),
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
        "tailscale": "done" if done_ready else ("active" if phase == "connecting_tailscale" else "pending"),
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
        return {
            "ok": True,
            "active": False,
            "confirmed": row["status"] == "completed",
            "message": "Sesi RDP sudah tidak aktif.",
        }

    if row["status"] == PROVISIONING_STATUS or row["run_id"] is None:
        _oplog("RDP_STOP_REQUEST", user_id, int(row["id"]), run_id=row["run_id"], stage="provisioning")
        db.execute(
            "UPDATE rdp_sessions SET cancel_requested = 1, status = 'cancelling', "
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


def restart_session(app, user) -> dict[str, Any]:
    user_id = int(user["id"])
    row = latest_session_row(user_id)
    _oplog(
        "RDP_RESTART_REQUEST",
        user_id,
        int(row["id"]) if row else None,
        active=bool(row and _session_is_active(row)),
    )
    if row and _session_is_active(row):
        stop_result = stop_session(user, wait_seconds=20)
        if not stop_result.get("confirmed"):
            _oplog("RDP_OPERATION_FAILED", user_id, int(row["id"]), stage="restart", reason="stop_unconfirmed")
            raise ActiveSessionError(
                "Sesi sebelumnya belum berhenti menurut GitHub. Tunggu sampai status berhenti, lalu coba restart lagi."
            )
    return start_session(app, user)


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
    for secret in secrets_to_hide:
        if secret and len(secret) >= 6:
            cleaned = cleaned.replace(secret, "[redacted]")
    return cleaned


def _phase_from_logs(text: str) -> str | None:
    markers = [
        ("Desktop is live", "ready"),
        ("CONNECTION READY", "ready"),
        ("Publishing connection details", "ready"),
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
