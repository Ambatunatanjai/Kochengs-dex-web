"""Halaman dashboard dan endpoint JSON untuk kontrol RDP."""

from __future__ import annotations

import functools
from typing import Any, Callable

from flask import (
    Blueprint,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from . import db, rdp, security
from .crypto import EncryptionError, decrypt_text
from .extensions import limiter
from .github import GitHubClient, GitHubError
from .tailscale import validate_auth_key

bp = Blueprint("dashboard", __name__)


def api_errors(view: Callable) -> Callable:
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        try:
            return view(*args, **kwargs)
        except rdp.ActiveSessionError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 409
        except rdp.ConfigError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        except rdp.SessionNotFoundError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        except GitHubError as exc:
            if exc.status == 401:
                code = 401
            elif exc.status in (403, 404):
                code = 403 if exc.status == 403 else 404
            elif exc.status == 429:
                code = 429
            elif exc.status and 400 <= exc.status < 500:
                code = 400
            else:
                code = 502
            return jsonify({"ok": False, "error": str(exc)}), code
        except EncryptionError:
            current_app.logger.exception("Kesalahan enkripsi kredensial")
            return (
                jsonify(
                    {
                        "ok": False,
                        "error": "Kredensial tidak dapat dibuka. Hubungi administrator.",
                    }
                ),
                500,
            )
        except Exception:
            current_app.logger.exception("API error pada %s", request.path)
            return (
                jsonify(
                    {
                        "ok": False,
                        "error": "Terjadi kesalahan internal. Silakan coba lagi.",
                    }
                ),
                500,
            )

    return wrapped


# ---------------------------------------------------------------------------
# Halaman
# ---------------------------------------------------------------------------
@bp.get("/")
def index():
    if g.get("user") is None:
        return render_template("landing.html", active_page="landing")
    return redirect(url_for("dashboard.dashboard"))


@bp.get("/dashboard")
@security.login_required
def dashboard():
    status = rdp.status_payload(g.user)
    return render_template(
        "dashboard.html",
        status=status,
        config=status["config"],
        session=status["session"],
        phases=status["phases"],
        activity=status["activity"],
        active_page="dashboard",
    )


@bp.get("/repository")
@security.login_required
def repository_page():
    config = rdp.public_config(g.user["id"])
    history = rdp.session_history(g.user["id"], limit=15)
    return render_template(
        "repository.html",
        config=config,
        history=history,
        active_page="repository",
    )


@bp.get("/settings")
@security.login_required
def settings():
    user_id = g.user["id"]
    config = rdp.public_config(user_id)
    credentials = rdp.credential_status(user_id)
    login_sessions = security.list_sessions(user_id)
    rdp_session = rdp.public_session(rdp.latest_session_row(user_id))
    audit_rows = db.query_all(
        "SELECT action, detail, ip, created_at FROM audit_logs WHERE user_id = ? ORDER BY id DESC LIMIT 25",
        (user_id,),
    )
    return render_template(
        "settings.html",
        config=config,
        credentials=credentials,
        login_sessions=login_sessions,
        rdp_session=rdp_session,
        audit_rows=audit_rows,
        active_page="settings",
    )


@bp.post("/settings")
@security.login_required
@limiter.limit("30 per minute")
def settings_save():
    """Penyimpanan konfigurasi jalur native (tanpa JavaScript).

    Form Settings sengaja dapat dikirim sebagai POST form biasa: bila
    JavaScript gagal dimuat/berjalan di browser, penyimpanan tetap terjadi
    di server yang sama (validasi & enkripsi identik dengan /api/config),
    lalu pengguna diarahkan kembali ke Settings dengan pesan flash.
    Saat JavaScript tersedia, handler submit mengintersep dan memakai
    /api/config seperti biasa sehingga jalur ini tidak terpakai.
    """
    data = {key: value for key, value in request.form.items()}
    try:
        rdp.save_configuration(g.user, data)
    except rdp.ConfigError as exc:
        flash(str(exc), "error")
    except EncryptionError:
        current_app.logger.exception("Gagal menyimpan konfigurasi (enkripsi)")
        flash("Konfigurasi tidak dapat disimpan karena kredensial gagal dienkripsi. Hubungi administrator.", "error")
    else:
        security.audit("config_saved")
        flash("Konfigurasi berhasil disimpan.", "success")
    return redirect(url_for("dashboard.settings"))


@bp.get("/monitor")
@security.login_required
def monitor():
    session = rdp.public_session(rdp.latest_session_row(g.user["id"]))
    return render_template(
        "monitor.html",
        session=session,
        active_page="monitor",
    )


# ---------------------------------------------------------------------------
# API baca
# ---------------------------------------------------------------------------
@bp.get("/api/status")
@security.login_required
@limiter.limit("240 per minute")
@api_errors
def api_status():
    return jsonify(rdp.status_payload(g.user))


@bp.get("/api/logs")
@security.login_required
@limiter.limit("180 per minute")
@api_errors
def api_logs():
    return jsonify(rdp.get_logs(g.user))


@bp.get("/api/connection")
@security.login_required
@limiter.limit("120 per minute")
@api_errors
def api_connection():
    reveal = request.args.get("reveal") == "1"
    payload = rdp.connection_payload(g.user, reveal=reveal)
    if reveal and payload.get("password"):
        security.audit("connection_password_revealed", "owner")
    return jsonify(payload)


@bp.get("/api/repository")
@security.login_required
@limiter.limit("120 per minute")
@api_errors
def api_repository():
    force = request.args.get("refresh") == "1"
    return jsonify(rdp.repository_overview(g.user["id"], force=force))


def _int_arg(name: str, default: int, minimum: int = 1, maximum: int = 200) -> int:
    try:
        value = int(request.args.get(name, default))
    except (TypeError, ValueError):
        value = default
    return min(max(value, minimum), maximum)


@bp.get("/api/sessions")
@security.login_required
@limiter.limit("120 per minute")
@api_errors
def api_sessions():
    return jsonify(
        {
            "ok": True,
            "sessions": rdp.session_history(g.user["id"], limit=_int_arg("limit", 20, 1, 100)),
        }
    )


@bp.get("/api/activity")
@security.login_required
@limiter.limit("120 per minute")
@api_errors
def api_activity():
    rows = db.query_all(
        "SELECT level, source, message, created_at FROM activity_logs WHERE user_id = ? ORDER BY id DESC LIMIT ?",
        (g.user["id"], _int_arg("limit", 30, 1, 200)),
    )
    return jsonify({"ok": True, "activity": [dict(row) for row in rows]})


# ---------------------------------------------------------------------------
# Validasi konfigurasi
# ---------------------------------------------------------------------------
def _payload() -> dict[str, Any]:
    data = request.get_json(silent=True)
    if isinstance(data, dict):
        return data
    return {key: value for key, value in request.form.items()}


@bp.post("/api/validate/github")
@security.login_required
@limiter.limit("20 per minute")
@api_errors
def validate_github():
    data = _payload()
    token = (data.get("github_token") or "").strip()
    source = "input"
    if not token:
        token, source = rdp.resolve_github_token(g.user["id"])
    info = GitHubClient(token, api_url=current_app.config["GITHUB_API_URL"]).check_token()
    login_matches = str(info.get("login", "")).lower() == str(g.user["login"]).lower()
    scopes = [scope.strip() for scope in (info.get("scopes") or "").split(",") if scope.strip()]
    checks = [
        {
            "name": "account",
            "ok": bool(info.get("login")),
            "message": f"Terhubung sebagai @{info.get('login')}.",
        },
        {
            "name": "owner",
            "ok": login_matches,
            "message": (
                "Token milik akun yang sedang login."
                if login_matches
                else f"Token milik @{info.get('login')}, bukan akun yang login. Gunakan token dari akun ini."
            ),
        },
    ]
    if scopes:
        has_repo = "repo" in scopes
        has_workflow = "workflow" in scopes
        checks.append(
            {
                "name": "scopes",
                "ok": has_repo and has_workflow,
                "message": (
                    "Scope token mencakup repo dan workflow."
                    if has_repo and has_workflow
                    else "Scope token belum lengkap. Classic PAT memerlukan 'repo' dan 'workflow'."
                ),
            }
        )
    else:
        checks.append(
            {
                "name": "scopes",
                "ok": True,
                "message": "Token fine-grained terdeteksi; izin akan diverifikasi saat provisioning.",
            }
        )
    valid = all(item["ok"] for item in checks)
    security.audit("github_token_validated", f"source={source} valid={valid}")
    return jsonify(
        {
            "ok": True,
            "valid": valid,
            "source": source,
            "login": info.get("login"),
            "checks": checks,
            "message": "Token GitHub valid." if valid else "Token GitHub belum memenuhi persyaratan.",
        }
    )


@bp.post("/api/validate/tailscale")
@security.login_required
@limiter.limit("20 per minute")
@api_errors
def validate_tailscale():
    data = _payload()
    key = (data.get("tailscale_auth_key") or "").strip()
    source = "input"
    if not key:
        row = db.query_one(
            "SELECT ciphertext FROM credentials WHERE user_id = ? AND kind = 'tailscale'",
            (g.user["id"],),
        )
        if row is None:
            raise rdp.ConfigError("Tailscale auth key belum diisi.")
        key = decrypt_text(row["ciphertext"])
        source = "stored"
    result = validate_auth_key(key)
    security.audit("tailscale_key_validated", f"source={source} valid={result['valid']}")
    return jsonify({**result, "ok": True, "source": source})


# ---------------------------------------------------------------------------
# Aksi
# ---------------------------------------------------------------------------
@bp.post("/api/config")
@security.login_required
@limiter.limit("30 per minute")
@api_errors
def save_config():
    data = _payload()
    config = rdp.save_configuration(g.user, data)
    security.audit("config_saved")
    return jsonify(
        {
            "ok": True,
            "config": config,
            "message": "Konfigurasi berhasil disimpan.",
        }
    )


@bp.post("/api/config/delete")
@security.login_required
@limiter.limit("5 per minute")
@api_errors
def delete_config():
    data = _payload()
    delete_repository = str(data.get("delete_repository", "")).strip().lower() in {
        "1",
        "true",
        "on",
        "yes",
    }
    result = rdp.delete_configuration(g.user["id"], delete_repository=delete_repository)
    return jsonify(result)


@bp.post("/api/start")
@security.login_required
@limiter.limit("6 per minute")
@api_errors
def start_rdp():
    app_object = current_app._get_current_object()
    session_row = rdp.start_session(app_object, g.user)
    security.audit("rdp_start", f"run={session_row.get('run_id')}")
    return (
        jsonify(
            {
                "ok": True,
                "session": session_row,
                "message": (
                    "Provisioning dimulai. Repository, secrets, dan workflow sedang disiapkan."
                    if session_row.get("run_id") is None
                    else "Workflow RDP dijalankan."
                ),
            }
        ),
        202,
    )


@bp.post("/api/stop")
@security.login_required
@limiter.limit("20 per minute")
@api_errors
def stop_rdp():
    result = rdp.stop_session(g.user)
    return jsonify(result)


@bp.post("/api/restart")
@security.login_required
@limiter.limit("6 per minute")
@api_errors
def restart_rdp():
    app_object = current_app._get_current_object()
    session_row = rdp.restart_session(app_object, g.user)
    security.audit("rdp_restart", f"run={session_row.get('run_id')}")
    return (
        jsonify(
            {
                "ok": True,
                "session": session_row,
                "message": "Sesi lama dihentikan dan workflow RDP baru dijalankan.",
            }
        ),
        202,
    )


@bp.post("/api/repository/sync")
@security.login_required
@limiter.limit("6 per minute")
@api_errors
def sync_repository():
    result = rdp.sync_repository(g.user["id"])
    security.audit("repository_synced", result.get("full_name", ""))
    return jsonify(
        {
            "ok": True,
            "repository": result,
            "message": "File proyek berhasil disinkronkan ke repository.",
        }
    )
