"""Keamanan sesi, CSRF, audit, dan header HTTP."""

from __future__ import annotations

import functools
import secrets
from datetime import timedelta
from typing import Any, Callable

from flask import (
    current_app,
    g,
    jsonify,
    redirect,
    request,
    session,
    url_for,
)

from . import db
from .crypto import constant_time_compare

MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
PUBLIC_ENDPOINTS = {
    "static",
    "auth.login",
    "auth.github_start",
    "auth.github_callback",
    "health.health",
}
CSRF_SESSION_KEY = "_csrf_token"


def is_api_request() -> bool:
    return request.path.startswith("/api/")


def client_ip() -> str | None:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded and current_app.config.get("TRUST_PROXY"):
        return forwarded.split(",")[0].strip()
    return request.remote_addr


def csrf_token() -> str:
    token = session.get(CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = token
    return token


def _clean_session() -> None:
    session.pop("user_id", None)
    session.pop("sid", None)


def _load_authenticated_user() -> None:
    g.user = None
    g.auth_session = None
    user_id = session.get("user_id")
    sid = session.get("sid")
    if not user_id or not sid:
        return

    auth_session = db.query_one("SELECT * FROM auth_sessions WHERE id = ? AND user_id = ?", (sid, user_id))
    expires_at = db.parse_iso(auth_session["expires_at"]) if auth_session else None
    if auth_session is None or auth_session["revoked_at"] or expires_at is None or expires_at <= db.utcnow():
        _clean_session()
        return

    user = db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if user is None:
        _clean_session()
        return

    g.user = user
    g.auth_session = auth_session
    last_seen = db.parse_iso(auth_session["last_seen_at"])
    if last_seen is None or (db.utcnow() - last_seen).total_seconds() > 60:
        db.execute(
            "UPDATE auth_sessions SET last_seen_at = ? WHERE id = ?",
            (db.iso(), sid),
        )


def _csrf_error():
    message = "Token CSRF tidak valid. Muat ulang halaman lalu coba lagi."
    if is_api_request():
        return jsonify({"ok": False, "error": message}), 400
    return message, 400


def _check_csrf() -> Any:
    if request.method not in MUTATING_METHODS:
        return None
    if request.endpoint in PUBLIC_ENDPOINTS:
        return None
    expected = session.get(CSRF_SESSION_KEY)
    supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
    if not expected or not supplied or not constant_time_compare(expected, supplied):
        current_app.logger.warning("CSRF validation failed for %s %s", request.method, request.path)
        return _csrf_error()
    return None


def _security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "img-src 'self' data: https://avatars.githubusercontent.com; "
        "style-src 'self'; script-src 'self'; connect-src 'self'; "
        "font-src 'self'; object-src 'none'; frame-src 'none'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    )
    if current_app.config.get("SESSION_COOKIE_SECURE"):
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if g.get("user") is not None or request.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store, max-age=0")
    return response


def init_app(app) -> None:
    app.before_request(_load_authenticated_user)
    app.before_request(_check_csrf)
    app.after_request(_security_headers)
    app.jinja_env.globals["csrf_token"] = csrf_token
    app.jinja_env.globals["current_path"] = lambda: request.path


# ---------------------------------------------------------------------------
# Sesi login
# ---------------------------------------------------------------------------
def start_user_session(user_id: int) -> None:
    sid = secrets.token_urlsafe(32)
    now = db.utcnow()
    lifetime = current_app.config.get("PERMANENT_SESSION_LIFETIME") or timedelta(hours=12)
    expires = now + lifetime
    db.execute(
        "INSERT INTO auth_sessions (id, user_id, ip, user_agent, created_at, last_seen_at, expires_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            sid,
            user_id,
            client_ip(),
            (request.user_agent.string or "")[:300],
            db.iso(now),
            db.iso(now),
            db.iso(expires),
        ),
    )
    # Mencegah session fixation: bersihkan sesi lama, lalu simpan sesi baru.
    session.clear()
    session["sid"] = sid
    session["user_id"] = user_id
    session.permanent = True
    session["logged_in_at"] = db.iso(now)


def end_current_session() -> None:
    sid = session.get("sid")
    if sid:
        db.execute(
            "UPDATE auth_sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            (db.iso(), sid),
        )
    _clean_session()


def revoke_other_sessions(user_id: int) -> int:
    sid = session.get("sid")
    cursor = db.execute(
        "UPDATE auth_sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL",
        (db.iso(), user_id, sid),
    )
    return cursor.rowcount or 0


def list_sessions(user_id: int) -> list:
    return db.query_all(
        "SELECT * FROM auth_sessions WHERE user_id = ? ORDER BY created_at DESC",
        (user_id,),
    )


# ---------------------------------------------------------------------------
# Decorator
# ---------------------------------------------------------------------------
def login_required(view: Callable) -> Callable:
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            if is_api_request():
                return (
                    jsonify(
                        {
                            "ok": False,
                            "error": "Sesi login tidak valid. Silakan login kembali.",
                            "login_required": True,
                        }
                    ),
                    401,
                )
            return redirect(url_for("auth.login", next=request.full_path))
        return view(*args, **kwargs)

    return wrapped


def audit(action: str, detail: str = "", user_id: int | None = None) -> None:
    try:
        user_id = user_id if user_id is not None else (g.user["id"] if g.get("user") else None)
        db.add_audit(user_id, action, detail, client_ip(), request.user_agent.string)
    except Exception:  # pragma: no cover - audit tidak boleh memutus request
        current_app.logger.exception("Gagal menulis audit log")
