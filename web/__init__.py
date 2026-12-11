"""Application factory Kochengsdex Web Control Panel."""

from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, g, jsonify, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix

from config import Config

from . import db, security
from .extensions import limiter
from .github import USER_AGENT  # noqa: F401 - memastikan modul dependensi dimuat


def build_fingerprint(root: Path) -> str:
    """Sidik jari isi kode aplikasi (12 hex pertama SHA-256).

    Berubah setiap deploy yang mengubah kode Python/template/aset, sehingga
    status rilis yang benar-benar berjalan dapat diverifikasi dari
    `/healthz` tanpa menebak versi dari perilaku UI.
    """
    digest = hashlib.sha256()
    candidates: list[Path] = []
    for pattern in (
        "config.py",
        "app.py",
        "wsgi.py",
        "web/**/*.py",
        "static/css/style.css",
        "static/js/*.js",
        "templates/**/*.html",
    ):
        candidates.extend(sorted(root.glob(pattern)))
    for path in candidates:
        if path.is_file():
            digest.update(path.relative_to(root).as_posix().encode("utf-8"))
            digest.update(path.read_bytes())
    return digest.hexdigest()[:12]


def create_app(config_object=Config, overrides: dict | None = None) -> Flask:
    app = Flask(__name__, template_folder="../templates", static_folder="../static")
    app.config.from_object(config_object)
    if overrides:
        app.config.update(overrides)

    problems = []
    if not app.config.get("SECRET_KEY") or len(str(app.config["SECRET_KEY"])) < 32:
        problems.append("SECRET_KEY minimal 32 karakter")
    if not app.config.get("ENCRYPTION_KEY"):
        problems.append("ENCRYPTION_KEY belum diisi")
    if problems:
        raise RuntimeError(
            "Konfigurasi keamanan belum lengkap: "
            + ", ".join(problems)
            + ". Salin .env.example menjadi .env dan isi nilainya."
        )

    app.json.sort_keys = False
    app.json.ensure_ascii = False
    app.config["BUILD_FINGERPRINT"] = build_fingerprint(Path(app.root_path).parent)
    app.config.setdefault("SESSION_COOKIE_NAME", "kochengsdex_session")

    if app.config.get("TRUST_PROXY"):
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=int(app.config.get("BEHIND_PROXY_COUNT", 1)), x_proto=1, x_host=1)

    limiter.init_app(app)
    db.init_app(app)
    security.init_app(app)

    from . import admin, auth, bot, dashboard, google_auth, health

    app.register_blueprint(auth.bp)
    app.register_blueprint(google_auth.bp)
    app.register_blueprint(dashboard.bp)
    app.register_blueprint(bot.bp)
    app.register_blueprint(admin.bp)
    app.register_blueprint(health.bp)

    with app.app_context():
        applied = db.migrate(app)
        if applied:
            app.logger.info("Migrasi database diterapkan: %s", ", ".join(applied))

    # Scheduler kedaluwarsa/auto-run backend (thread daemon; jadwal dari DB
    # sehingga pulih setelah restart dan tidak bergantung browser). Kegagalan
    # memulai scheduler tidak boleh menggagalkan aplikasi.
    try:
        from . import rdp_scheduler

        rdp_scheduler.start_scheduler(app)
    except Exception:
        app.logger.exception("rdp_scheduler: gagal memulai scheduler sesi RDP")

    _register_context(app)
    _register_error_handlers(app)
    _register_cli(app)

    app.logger.setLevel(logging.INFO)
    app.logger.info("Kochengsdex Web Control Panel siap (env=%s)", app.config.get("ENV_NAME"))
    return app


def _register_context(app: Flask) -> None:
    # Versi aset otomatis dari isi file: setiap perubahan CSS/JS menghasilkan
    # URL baru (?v=<hash>), sehingga browser/proxy tidak pernah menyajikan
    # aset lama tanpa batas setelah deploy — tanpa perlu menaikkan angka
    # versi secara manual setiap perubahan.
    digest = hashlib.sha256()
    for relative in (
        "css/style.css",
        "js/app.js",
        "js/dashboard.js",
        "js/summary.js",
        "js/rdp.js",
        "js/activity.js",
        "js/backup.js",
        "js/settings.js",
        "js/bot.js",
        "js/repository.js",
        "js/monitor.js",
        "js/landing.js",
        "js/admin.js",
        "images/logo.svg",
    ):
        asset_path = Path(app.static_folder or "") / relative
        try:
            digest.update(asset_path.read_bytes())
        except OSError:
            digest.update(relative.encode("utf-8"))
    asset_version = digest.hexdigest()[:12]

    @app.context_processor
    def inject_globals():
        current_role = None
        announcement = ""
        if g.get("user") is not None:
            current_role = security.user_role(g.get("user"))
        try:
            row = db.query_one("SELECT value FROM app_settings WHERE key = 'announcement'")
            announcement = str(row["value"] or "") if row else ""
        except Exception:
            announcement = ""
        return {
            "current_user": g.get("user"),
            "current_role": current_role,
            "announcement": announcement,
            "current_year": datetime.now(timezone.utc).year,
            "asset_version": asset_version,
            "build_version": app.config.get("BUILD_FINGERPRINT", ""),
            "app_name": app.config.get("APP_NAME", "Kochengsdex"),
            "app_tagline": app.config.get("APP_TAGLINE", "RDP Control Panel"),
            "support_url": app.config.get("SUPPORT_URL", ""),
            "oauth_enabled": bool(app.config.get("GITHUB_CLIENT_ID") and app.config.get("GITHUB_CLIENT_SECRET")),
            "google_oauth_enabled": bool(app.config.get("GOOGLE_CLIENT_ID") and app.config.get("GOOGLE_CLIENT_SECRET")),
            "max_session_minutes": app.config.get("MAX_SESSION_MINUTES", 355),
            "default_session_minutes": app.config.get("DEFAULT_SESSION_MINUTES", 350),
            "session_durations": [
                {"minutes": int(m), "label": (f"{int(m) // 60} jam" if int(m) % 60 == 0 else f"{int(m)} menit")}
                for m in (app.config.get("ALLOWED_SESSION_MINUTES") or (10, 20, 60, 120, 180, 240, 300, 360))
            ],
            "auto_run_duration_minutes": int(app.config.get("AUTO_RUN_SESSION_MINUTES", 360)),
        }

    @app.template_filter("human_dt")
    def human_dt(value):
        # Seluruh aplikasi menampilkan waktu dalam WIB (Asia/Jakarta);
        # timestamp tersimpan tetap UTC dan hanya dikonversi di sini.
        if not value:
            return "—"
        try:
            return db.format_display(str(value))
        except Exception:
            return str(value)

    @app.template_filter("initial")
    def initial(value):
        text = (value or "").strip()
        return text[0].upper() if text else "K"


def _wants_json() -> bool:
    return request.path.startswith("/api/") or request.accept_mimetypes.best == "application/json"


def _register_error_handlers(app: Flask) -> None:
    @app.errorhandler(400)
    def bad_request(error):
        message = getattr(error, "description", "Permintaan tidak valid.")
        if _wants_json():
            return jsonify({"ok": False, "error": message}), 400
        return render_template("errors/400.html", message=message), 400

    @app.errorhandler(403)
    def forbidden(error):
        if _wants_json():
            return jsonify({"ok": False, "error": "Akses ditolak."}), 403
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found(error):
        if _wants_json():
            return jsonify({"ok": False, "error": "Endpoint tidak ditemukan."}), 404
        return render_template("errors/404.html"), 404

    @app.errorhandler(413)
    def too_large(error):
        message = "Permintaan terlalu besar."
        if _wants_json():
            return jsonify({"ok": False, "error": message}), 413
        return render_template("errors/400.html", message=message), 413

    @app.errorhandler(429)
    def rate_limited(error):
        message = "Terlalu banyak permintaan. Tunggu sebentar lalu coba lagi."
        if _wants_json():
            return jsonify({"ok": False, "error": message}), 429
        return render_template("errors/429.html", message=message), 429

    @app.errorhandler(500)
    def server_error(error):
        app.logger.exception("Unhandled server error")
        message = "Terjadi kesalahan pada server. Silakan coba lagi."
        if _wants_json():
            return jsonify({"ok": False, "error": message}), 500
        return render_template("errors/500.html"), 500


def _register_cli(app: Flask) -> None:
    @app.cli.command("generate-keys")
    def generate_keys():
        """Cetak SECRET_KEY dan ENCRYPTION_KEY untuk file .env."""

        import secrets

        from cryptography.fernet import Fernet

        print("SECRET_KEY=" + secrets.token_urlsafe(48))
        print("ENCRYPTION_KEY=" + Fernet.generate_key().decode("ascii"))

    @app.cli.command("check-config")
    def check_config():
        """Validasi konfigurasi environment."""

        problems = Config.validate()
        if not problems:
            print("Konfigurasi valid.")
            return
        for problem in problems:
            print("- " + problem)
        raise SystemExit(1)
