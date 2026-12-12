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

from . import backup as backup_service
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
    """Dashboard = ringkasan kondisi RDP & pemakaian resource saja.

    Pengaturan sesi ada di halaman RDP, tombol kontrol di Kontrol RDP,
    aktivitas di Activity Log, dan backup di halaman Backup.
    """
    status = rdp.status_payload(g.user)
    return render_template(
        "dashboard.html",
        status=status,
        config=status["config"],
        session=status["session"],
        resources=status.get("resources") or rdp.resources_payload(g.user["id"]),
        persistent=status.get("persistent") or rdp.persistent_payload(g.user["id"]),
        active_page="dashboard",
    )


@bp.get("/rdp")
@security.login_required
def rdp_page():
    """Halaman RDP: informasi sesi terpakai + pengaturan sesi & storage."""
    user_id = g.user["id"]
    status = rdp.status_payload(g.user)
    try:
        connection_password = rdp.connection_payload(g.user, reveal=True).get("password")
    except Exception:
        current_app.logger.exception("Gagal memuat password sesi untuk halaman RDP")
        connection_password = None
    return render_template(
        "rdp.html",
        status=status,
        config=status["config"],
        session=status["session"],
        durations=rdp.allowed_durations_payload(),
        persistent=status.get("persistent") or rdp.persistent_payload(user_id),
        connection_password=connection_password,
        active_page="rdp",
    )


@bp.get("/control")
@security.login_required
def control_page():
    """Halaman Kontrol RDP: Start/Stop/Restart + status proses saja."""
    status = rdp.status_payload(g.user)
    config = status["config"]
    session = status["session"]
    # Ringkasan pilihan yang akan dipakai START berikut (preferensi halaman RDP).
    if session and session.get("duration_minutes"):
        run_duration_label = session.get("duration_label") or rdp.duration_label(session["duration_minutes"])
        run_auto = bool(session.get("auto_run_enabled"))
    else:
        run_duration_label = config.get("preferred_duration_label") or rdp.duration_label(
            config.get("preferred_duration_minutes")
        )
        run_auto = bool(
            config.get("preferred_auto_run_enabled")
            and config.get("preferred_duration_minutes") == int(current_app.config.get("AUTO_RUN_SESSION_MINUTES", 360))
        )
    run_connection_mode = (
        (session or {}).get("connection_mode") or config.get("preferred_connection_mode") or "tailscale"
    )
    return render_template(
        "control.html",
        status=status,
        config=config,
        session=session,
        phases=status["phases"],
        run_duration_label=run_duration_label,
        run_auto_run_enabled=run_auto,
        run_connection_mode=run_connection_mode,
        run_connection_mode_label=rdp.gateway.mode_label(run_connection_mode),
        active_page="control",
    )


@bp.get("/activity")
@security.login_required
def activity_page():
    """Halaman Activity Log milik pengguna ini, terbaru dulu, bisa difilter."""
    user_id = g.user["id"]
    level = (request.args.get("level") or "").strip() or None
    source = (request.args.get("source") or "").strip() or None
    query = (request.args.get("q") or "").strip() or None
    items = rdp.activity_items(user_id, limit=100, level=level, source=source, query=query)
    return render_template(
        "activity.html",
        items=items,
        sources=rdp.activity_sources(user_id),
        selected_level=level or "",
        selected_source=source or "",
        query=query or "",
        active_page="activity",
    )


@bp.get("/backup")
@security.login_required
def backup_page():
    """Halaman Backup: daftar salinan arsip persistent-data di storage panel."""
    error = None
    listing: dict[str, Any] = {"backups": [], "total_backups": 0, "total_bytes": 0, "session_active": False}
    try:
        listing = backup_service.list_backups(g.user["id"])
    except (rdp.ConfigError, GitHubError) as exc:
        error = str(exc)
    except Exception:
        current_app.logger.exception("Gagal memuat daftar backup")
        error = "Daftar backup tidak dapat dimuat saat ini. Silakan coba lagi."
    latest = listing.get("backups", [{}])[0] if listing.get("backups") else {}
    return render_template(
        "backup.html",
        backups=listing.get("backups", []),
        total_backups=listing.get("total_backups", 0),
        total_bytes=listing.get("total_bytes", 0),
        latest_backup_at=latest.get("created_at") if latest else None,
        persistent=rdp.persistent_payload(g.user["id"]),
        backup_prefs=backup_service.backup_preferences(g.user["id"]),
        session_active=bool(listing.get("session_active")),
        backup_error=error,
        active_page="backup",
    )


@bp.get("/repository")
@security.login_required
def repository_page():
    config = rdp.public_config(g.user["id"])
    history = rdp.session_history(g.user["id"], limit=15)
    # ?refresh=1 memuat overview dari GitHub langsung di server (jalur
    # tanpa JavaScript); tanpa parameter halaman dirender dari konfigurasi
    # lokal dan data segar diambil JS seperti biasa.
    overview = None
    if request.args.get("refresh") == "1":
        overview = rdp.repository_overview(g.user["id"], force=True)
    initial_activity = [
        dict(row)
        for row in db.query_all(
            "SELECT id, level, source, message, created_at FROM activity_logs WHERE user_id = ? ORDER BY id DESC LIMIT 15",
            (g.user["id"],),
        )
    ]
    return render_template(
        "repository.html",
        config=config,
        history=history,
        overview=overview,
        initial_activity=initial_activity,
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


def _native_validation_flash(kind: str):
    """Jalankan validasi (GitHub/Tailscale) untuk form native tanpa JS."""
    try:
        if kind == "github":
            payload = _github_validation(g.user, request.form.get("github_token", ""))
            security.audit("github_token_validated", f"source={payload['source']} valid={payload['valid']}")
            if payload["valid"]:
                flash(f"Koneksi GitHub valid: terhubung sebagai @{payload['login']}.", "success")
            else:
                failed = next((item for item in payload["checks"] if not item["ok"]), None)
                flash((failed or {}).get("message") or payload["message"], "error")
            return redirect(url_for("dashboard.settings", _anchor="github"))

        payload = _tailscale_validation(g.user, request.form.get("tailscale_auth_key", ""))
        security.audit("tailscale_key_validated", f"source={payload['source']} valid={payload['valid']}")
        if payload["valid"]:
            flash(payload["message"], "success")
        else:
            failed = next((item for item in payload["checks"] if not item["ok"]), None)
            flash((failed or {}).get("message") or payload["message"], "error")
        return redirect(url_for("dashboard.settings", _anchor="tailscale"))
    except (rdp.ConfigError, GitHubError) as exc:
        flash(str(exc), "error")
    except EncryptionError:
        current_app.logger.exception("Validasi kredensial gagal (enkripsi)")
        flash("Kredensial tersimpan tidak dapat dibuka. Simpan ulang di Settings.", "error")
    anchor = "github" if kind == "github" else "tailscale"
    return redirect(url_for("dashboard.settings", _anchor=anchor))


@bp.post("/settings/test-github")
@security.login_required
@limiter.limit("20 per minute")
def settings_test_github():
    return _native_validation_flash("github")


@bp.post("/settings/test-tailscale")
@security.login_required
@limiter.limit("20 per minute")
def settings_test_tailscale():
    return _native_validation_flash("tailscale")


def _selection_from_form() -> dict[str, Any] | None:
    """Pilihan RUN dari form native; None bila form tidak mengirim pilihan."""
    if not any(
        key in request.form for key in ("duration_minutes", "auto_run_enabled", "persistent_enabled", "connection_mode")
    ):
        return None
    selection = {
        "duration_minutes": request.form.get("duration_minutes", ""),
        "auto_run_enabled": request.form.get("auto_run_enabled", ""),
    }
    if "connection_mode" in request.form:
        selection["connection_mode"] = request.form.get("connection_mode", "")
    # Persistent hanya dikirim bila memang ada kontrolnya pada form yang
    # dikirim, agar form launch native tidak mematikan penyimpanan secara
    # tak sengaja (checkbox yang tidak tercentang memang tidak terkirim).
    if "persistent_enabled" in request.form:
        selection["persistent_enabled"] = request.form.get("persistent_enabled", "")
    return selection


def _native_dashboard_action(action: str):
    """START/STOP/RESTART jalur native tanpa JavaScript (PRG + flash)."""
    try:
        app_object = current_app._get_current_object()
        if action == "stop":
            result = rdp.stop_session(g.user)
            flash(
                result.get("message") or "Permintaan penghentian dikirim.",
                "success" if result.get("confirmed") else "warning",
            )
        elif action == "restart":
            session = rdp.restart_session(app_object, g.user, _selection_from_form())
            flash(
                "Workflow RDP dijalankan."
                if session.get("run_id")
                else "Provisioning dimulai. Repository, secrets, dan workflow sedang disiapkan.",
                "success",
            )
        else:
            session = rdp.start_session(app_object, g.user, _selection_from_form() or {})
            flash(
                "Workflow RDP dijalankan."
                if session.get("run_id")
                else "Provisioning dimulai. Repository, secrets, dan workflow sedang disiapkan.",
                "success",
            )
    except (rdp.ConfigError, rdp.ActiveSessionError, GitHubError) as exc:
        flash(str(exc), "error")
    except EncryptionError:
        current_app.logger.exception("Aksi RDP gagal (enkripsi)")
        flash("Kredensial tersimpan tidak dapat dibuka. Simpan ulang konfigurasi di Settings.", "error")
    except Exception:
        current_app.logger.exception("Aksi RDP native gagal")
        flash("Terjadi kesalahan saat menjalankan aksi. Periksa log server.", "error")
    return redirect(url_for("dashboard.dashboard"))


@bp.post("/dashboard/start")
@security.login_required
@limiter.limit("6 per minute")
def dashboard_start():
    return _native_dashboard_action("start")


@bp.post("/dashboard/stop")
@security.login_required
@limiter.limit("20 per minute")
def dashboard_stop():
    return _native_dashboard_action("stop")


@bp.post("/dashboard/restart")
@security.login_required
@limiter.limit("6 per minute")
def dashboard_restart():
    return _native_dashboard_action("restart")


@bp.post("/dashboard/persistent")
@security.login_required
@limiter.limit("20 per minute")
def dashboard_persistent_native():
    """Toggle persistent storage jalur native (checkbox form tanpa JS)."""
    try:
        payload = rdp.set_persistent_enabled(g.user["id"], "persistent_enabled" in request.form)
        flash(
            "Penyimpanan data RDP aktif untuk sesi berikutnya."
            if payload["enabled"]
            else "Penyimpanan data RDP nonaktif. Data tersimpan sebelumnya tidak dihapus dan tidak dipakai pada sesi berikutnya.",
            "success",
        )
    except rdp.ConfigError as exc:
        flash(str(exc), "error")
    return redirect(url_for("dashboard.dashboard", _anchor="persistent-data"))


@bp.post("/dashboard/persistent/reset")
@security.login_required
@limiter.limit("5 per minute")
def dashboard_persistent_reset_native():
    """Reset persistent data jalur native; wajib checkbox konfirmasi."""
    try:
        if request.form.get("confirm") not in {"1", "on", "true"}:
            raise rdp.ConfigError("Centang konfirmasi terlebih dahulu untuk mereset data RDP tersimpan.")
        result = rdp.reset_persistent_data(g.user["id"])
        flash(
            f"Data RDP tersimpan berhasil direset ({result['deleted_files']} file dihapus permanen).",
            "success",
        )
    except (rdp.ConfigError, rdp.ActiveSessionError) as exc:
        flash(str(exc), "error")
    except GitHubError as exc:
        flash(f"Reset data gagal: {exc}", "error")
    return redirect(url_for("dashboard.dashboard", _anchor="persistent-data"))


@bp.post("/rdp/preferences")
@security.login_required
@limiter.limit("20 per minute")
def rdp_preferences_native():
    """Simpan preferensi durasi/auto-run dari halaman RDP (jalur native)."""
    try:
        prefs = rdp.set_rdp_preferences(
            g.user["id"],
            {
                "duration_minutes": request.form.get("duration_minutes", ""),
                "auto_run_enabled": request.form.get("auto_run_enabled", ""),
                "connection_mode": request.form.get("connection_mode", ""),
            },
        )
        security.audit("rdp_preferences_saved", f"duration={prefs['duration_minutes']}")
        flash(
            f"Pengaturan sesi disimpan: durasi {prefs['duration_label']}"
            + (" dengan auto-run aktif." if prefs["auto_run_enabled"] else "."),
            "success",
        )
    except rdp.ConfigError as exc:
        flash(str(exc), "error")
    return redirect(url_for("dashboard.rdp_page", _anchor="session-settings"))


def _native_backup_action(action: str):
    try:
        if action == "create":
            result = backup_service.create_backup(g.user["id"])
            flash(f"Backup berhasil dibuat: {result['name']} ({result['file_count']} file).", "success")
        elif action == "restore":
            result = backup_service.restore_backup(g.user["id"], request.form.get("name", ""))
            flash(
                f"Backup {result['name']} dipulihkan ke storage panel ({result['restored_files']} file).",
                "success",
            )
        else:
            result = backup_service.delete_backup(g.user["id"], request.form.get("name", ""))
            flash(f"Backup {result['name']} berhasil dihapus permanen.", "success")
    except (rdp.ConfigError, rdp.ActiveSessionError) as exc:
        flash(str(exc), "error")
    except GitHubError as exc:
        flash(f"Tindakan backup gagal: {exc}", "error")
    except EncryptionError:
        current_app.logger.exception("Aksi backup native gagal (enkripsi)")
        flash("Kredensial tidak dapat dibuka. Simpan ulang konfigurasi di Settings.", "error")
    return redirect(url_for("dashboard.backup_page"))


@bp.post("/backup/preferences")
@security.login_required
@limiter.limit("10 per minute")
def backup_preferences_native():
    try:
        prefs = backup_service.set_backup_preferences(
            g.user["id"],
            {
                "enabled": request.form.get("backup_auto_enabled", ""),
                # Checkbox: field hanya ada bila tercentang (form native).
                "auto_restore_enabled": request.form.get("backup_auto_restore_enabled", ""),
                "interval_minutes": request.form.get("backup_auto_interval_minutes", ""),
                "custom_minutes": request.form.get("backup_auto_custom_minutes", ""),
            },
        )
        flash(
            "Backup otomatis aktif. Sistem akan membuat backup berkala di backend."
            if prefs["auto_enabled"]
            else "Backup otomatis nonaktif.",
            "success",
        )
    except rdp.ConfigError as exc:
        flash(str(exc), "error")
    return redirect(url_for("dashboard.backup_page"))


@bp.post("/backup/create")
@security.login_required
@limiter.limit("5 per minute")
def backup_create_native():
    return _native_backup_action("create")


@bp.post("/backup/restore")
@security.login_required
@limiter.limit("5 per minute")
def backup_restore_native():
    return _native_backup_action("restore")


@bp.post("/backup/delete")
@security.login_required
@limiter.limit("5 per minute")
def backup_delete_native():
    return _native_backup_action("delete")


@bp.get("/monitor")
@security.login_required
def monitor():
    session = rdp.public_session(rdp.latest_session_row(g.user["id"]))
    try:
        logs_payload = rdp.get_logs(g.user)
    except Exception:
        current_app.logger.exception("Gagal memuat log workflow untuk monitor")
        logs_payload = {"available": False, "lines": [], "message": "Log workflow tidak dapat dimuat saat ini."}
    return render_template(
        "monitor.html",
        session=session,
        logs=logs_payload,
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
    # Tanpa parameter: perilaku lama (ekor log terbaru, polling frontend).
    # ?offset=N&limit=M: irisan log absolut untuk melihat bagian awal.
    offset = None
    if "offset" in request.args:
        try:
            offset = max(0, int(request.args.get("offset", 0)))
        except (TypeError, ValueError):
            offset = 0
    limit = _int_arg("limit", 500, 1, 2000) if "limit" in request.args else None
    return jsonify(rdp.get_logs(g.user, offset=offset, limit=limit))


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
    items = rdp.activity_items(
        g.user["id"],
        limit=_int_arg("limit", 30, 1, 200),
        level=(request.args.get("level") or "").strip() or None,
        source=(request.args.get("source") or "").strip() or None,
        query=(request.args.get("q") or "").strip() or None,
    )
    return jsonify({"ok": True, "activity": items})


# ---------------------------------------------------------------------------
# Validasi konfigurasi
# ---------------------------------------------------------------------------
def _payload() -> dict[str, Any]:
    data = request.get_json(silent=True)
    if isinstance(data, dict):
        return data
    return {key: value for key, value in request.form.items()}


def _github_validation(user, token: str) -> dict[str, Any]:
    """Payload validasi GitHub yang sama untuk API JSON dan form native."""
    token = (token or "").strip()
    source = "input"
    if not token:
        token, source = rdp.resolve_github_token(user["id"])
    info = GitHubClient(token, api_url=current_app.config["GITHUB_API_URL"]).check_token()
    login_matches = str(info.get("login", "")).lower() == str(user["login"]).lower()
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
    return {
        "valid": valid,
        "source": source,
        "login": info.get("login"),
        "checks": checks,
        "message": "Token GitHub valid." if valid else "Token GitHub belum memenuhi persyaratan.",
    }


def _tailscale_validation(user, key: str) -> dict[str, Any]:
    """Payload validasi Tailscale yang sama untuk API JSON dan form native."""
    key = (key or "").strip()
    source = "input"
    if not key:
        row = db.query_one(
            "SELECT ciphertext FROM credentials WHERE user_id = ? AND kind = 'tailscale'",
            (user["id"],),
        )
        if row is None:
            raise rdp.ConfigError("Tailscale auth key belum diisi.")
        key = decrypt_text(row["ciphertext"])
        source = "stored"
    result = validate_auth_key(key)
    return {**result, "source": source}


@bp.post("/api/validate/github")
@security.login_required
@limiter.limit("20 per minute")
@api_errors
def validate_github():
    payload = _github_validation(g.user, (_payload().get("github_token") or ""))
    security.audit("github_token_validated", f"source={payload['source']} valid={payload['valid']}")
    return jsonify({"ok": True, **payload})


@bp.post("/api/validate/tailscale")
@security.login_required
@limiter.limit("20 per minute")
@api_errors
def validate_tailscale():
    payload = _tailscale_validation(g.user, (_payload().get("tailscale_auth_key") or ""))
    security.audit("tailscale_key_validated", f"source={payload['source']} valid={payload['valid']}")
    return jsonify({**payload, "ok": True})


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
    session_row = rdp.start_session(app_object, g.user, _payload())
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
    data = _payload()
    # Body kosong dari klien lama: pertahankan pilihan sesi sebelumnya.
    selection = (
        data
        if any(
            key in data
            for key in (
                "duration_minutes",
                "session_minutes",
                "auto_run_enabled",
                "auto_run",
                "persistent_enabled",
                "persistent",
                "connection_mode",
                "mode",
            )
        )
        else None
    )
    session_row = rdp.restart_session(app_object, g.user, selection)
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


@bp.post("/api/auto-run")
@security.login_required
@limiter.limit("20 per minute")
@api_errors
def set_auto_run():
    data = _payload()
    raw = data.get("enabled", data.get("auto_run_enabled", data.get("auto_run")))
    if raw is None:
        raise rdp.ConfigError("Status auto-run tidak dikirim.")
    enabled = str(raw).strip().lower() in {"1", "true", "on", "yes"} if not isinstance(raw, bool) else raw
    session = rdp.set_auto_run(g.user["id"], enabled)
    return jsonify(
        {
            "ok": True,
            "session": session,
            "message": (
                "Auto-run aktif. Sesi 6 jam akan dijalankan kembali otomatis setelah kedaluwarsa."
                if enabled
                else "Auto-run dinonaktifkan."
            ),
        }
    )


@bp.get("/api/persistent")
@security.login_required
@limiter.limit("60 per minute")
@api_errors
def get_persistent():
    if request.args.get("refresh") == "1":
        return jsonify({"ok": True, "persistent": rdp.refresh_persistent_size(g.user["id"])})
    return jsonify({"ok": True, "persistent": rdp.persistent_payload(g.user["id"])})


@bp.post("/api/persistent")
@security.login_required
@limiter.limit("20 per minute")
@api_errors
def set_persistent():
    data = _payload()
    raw = data.get("enabled", data.get("persistent_enabled", data.get("persistent")))
    if raw is None:
        raise rdp.ConfigError("Status penyimpanan data tidak dikirim.")
    enabled = raw if isinstance(raw, bool) else str(raw).strip().lower() in {"1", "true", "on", "yes"}
    payload = rdp.set_persistent_enabled(g.user["id"], enabled)
    return jsonify(
        {
            "ok": True,
            "persistent": payload,
            "message": (
                "Penyimpanan data RDP aktif untuk sesi berikutnya."
                if enabled
                else "Penyimpanan data RDP nonaktif. Data tersimpan sebelumnya tetap dipertahankan dan tidak dipakai pada sesi berikutnya."
            ),
        }
    )


@bp.post("/api/persistent/reset")
@security.login_required
@limiter.limit("5 per minute")
@api_errors
def reset_persistent():
    data = _payload()
    confirmed = data.get("confirm")
    if confirmed is not True and str(confirmed or "").strip().lower() not in {"1", "true", "on", "yes"}:
        raise rdp.ConfigError("Reset data RDP memerlukan konfirmasi eksplisit.")
    result = rdp.reset_persistent_data(g.user["id"])
    return jsonify(
        {
            "ok": True,
            "deleted_files": result["deleted_files"],
            "persistent": result["persistent"],
            "message": f"Data RDP tersimpan berhasil direset ({result['deleted_files']} file dihapus permanen).",
        }
    )


@bp.post("/api/rdp/preferences")
@security.login_required
@limiter.limit("20 per minute")
@api_errors
def save_rdp_preferences():
    prefs = rdp.set_rdp_preferences(g.user["id"], _payload())
    security.audit("rdp_preferences_saved", f"duration={prefs['duration_minutes']}")
    return jsonify(
        {
            "ok": True,
            "preferences": prefs,
            "message": (
                f"Pengaturan sesi disimpan: durasi {prefs['duration_label']}"
                + (" dengan auto-run aktif." if prefs["auto_run_enabled"] else ". Berlaku pada START berikutnya.")
            ),
        }
    )


@bp.get("/api/backups")
@security.login_required
@limiter.limit("30 per minute")
@api_errors
def api_backups():
    return jsonify({"ok": True, **backup_service.list_backups(g.user["id"])})


@bp.post("/api/backups/preferences")
@security.login_required
@limiter.limit("10 per minute")
@api_errors
def api_backup_preferences():
    prefs = backup_service.set_backup_preferences(g.user["id"], _payload())
    return jsonify(
        {
            "ok": True,
            "preferences": prefs,
            "message": (
                "Backup otomatis aktif. Sistem akan membuat backup berkala di backend."
                if prefs["auto_enabled"]
                else "Backup otomatis nonaktif."
            ),
        }
    )


@bp.post("/api/backups/create")
@security.login_required
@limiter.limit("5 per minute")
@api_errors
def api_backup_create():
    result = backup_service.create_backup(g.user["id"])
    return jsonify(
        {"ok": True, **result, "message": f"Backup berhasil dibuat: {result['name']} ({result['file_count']} file)."}
    )


@bp.post("/api/backups/restore")
@security.login_required
@limiter.limit("5 per minute")
@api_errors
def api_backup_restore():
    result = backup_service.restore_backup(g.user["id"], (_payload().get("name") or ""))
    return jsonify(
        {"ok": True, **result, "message": f"Backup {result['name']} dipulihkan ({result['restored_files']} file)."}
    )


@bp.post("/api/backups/delete")
@security.login_required
@limiter.limit("5 per minute")
@api_errors
def api_backup_delete():
    result = backup_service.delete_backup(g.user["id"], (_payload().get("name") or ""))
    return jsonify({"ok": True, **result, "message": f"Backup {result['name']} berhasil dihapus permanen."})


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
