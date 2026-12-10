"""Login GitHub OAuth dan manajemen sesi login."""

from __future__ import annotations

import secrets
from typing import Any

import requests
from flask import (
    Blueprint,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from . import db, security
from .crypto import encrypt_text
from .extensions import limiter
from .github import USER_AGENT, GitHubError

bp = Blueprint("auth", __name__)

STATE_SESSION_KEY = "oauth_state"
NEXT_SESSION_KEY = "oauth_next"


def _callback_url() -> str:
    configured = current_app.config.get("GITHUB_OAUTH_CALLBACK_URL")
    if configured:
        return configured
    return url_for("auth.github_callback", _external=True)


def _safe_next(target: str | None) -> str:
    if not target:
        return url_for("dashboard.index")
    candidate = str(target).strip()
    if not candidate.startswith("/") or candidate.startswith("//"):
        return url_for("dashboard.index")
    if "\\" in candidate or any(ord(char) < 32 for char in candidate):
        return url_for("dashboard.index")
    from urllib.parse import urlsplit

    parts = urlsplit(candidate)
    if parts.scheme or parts.netloc or not parts.path.startswith("/"):
        return url_for("dashboard.index")
    return candidate


def exchange_code_for_token(code: str) -> str:
    """Menukar authorization code menjadi access token GitHub."""

    payload = {
        "client_id": current_app.config["GITHUB_CLIENT_ID"],
        "client_secret": current_app.config["GITHUB_CLIENT_SECRET"],
        "code": code,
        "redirect_uri": _callback_url(),
    }
    try:
        response = requests.post(
            current_app.config["GITHUB_TOKEN_URL"],
            data=payload,
            headers={"Accept": "application/json", "User-Agent": USER_AGENT},
            timeout=20,
        )
    except requests.RequestException as exc:
        current_app.logger.warning("GitHub token exchange failed: %s", type(exc).__name__)
        raise GitHubError("Tidak dapat menghubungi GitHub untuk login.") from exc

    if response.status_code >= 400:
        raise GitHubError("GitHub menolak proses login. Silakan coba lagi.")

    try:
        data = response.json()
    except ValueError as exc:
        raise GitHubError("Respons login GitHub tidak valid.") from exc

    if data.get("error"):
        description = str(data.get("error_description") or data.get("error"))
        raise GitHubError(f"Login GitHub gagal: {description}")

    token = data.get("access_token")
    if not token:
        raise GitHubError("GitHub tidak mengembalikan access token.")
    return str(token)


def fetch_github_user(token: str) -> dict[str, Any]:
    """Mengambil profil GitHub dari token OAuth."""

    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
    }
    try:
        response = requests.get(
            f"{current_app.config['GITHUB_API_URL'].rstrip('/')}/user",
            headers=headers,
            timeout=20,
        )
    except requests.RequestException as exc:
        raise GitHubError("Tidak dapat mengambil profil GitHub.") from exc

    if response.status_code == 401:
        raise GitHubError("Access token GitHub tidak valid.")
    if response.status_code >= 400:
        raise GitHubError("GitHub gagal mengembalikan profil akun.")

    try:
        profile = response.json()
    except ValueError as exc:
        raise GitHubError("Profil GitHub tidak valid.") from exc

    email = profile.get("email")
    if not email:
        try:
            email_response = requests.get(
                f"{current_app.config['GITHUB_API_URL'].rstrip('/')}/user/emails",
                headers=headers,
                timeout=20,
            )
            if email_response.status_code == 200:
                emails = email_response.json()
                primary = next(
                    (item for item in emails if item.get("primary") and item.get("verified")),
                    None,
                )
                if primary:
                    email = primary.get("email")
        except (requests.RequestException, ValueError):
            email = None

    profile["_email"] = email
    profile["_scopes"] = response.headers.get("x-oauth-scopes", "")
    profile["_token_expires_at"] = response.headers.get("github-authentication-token-expiration", "")
    return profile


def _upsert_user(profile: dict[str, Any]) -> int:
    now = db.iso()
    existing = db.query_one("SELECT * FROM users WHERE github_id = ?", (profile["id"],))
    if existing:
        db.execute(
            "UPDATE users SET login = ?, name = ?, email = ?, avatar_url = ?, last_login_at = ? WHERE id = ?",
            (
                profile.get("login"),
                profile.get("name"),
                profile.get("_email"),
                profile.get("avatar_url"),
                now,
                existing["id"],
            ),
        )
        return int(existing["id"])

    cursor = db.execute(
        "INSERT INTO users (github_id, login, name, email, avatar_url, created_at, last_login_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            profile["id"],
            profile.get("login"),
            profile.get("name"),
            profile.get("_email"),
            profile.get("avatar_url"),
            now,
            now,
        ),
    )
    return int(cursor.lastrowid)


def _store_oauth_credential(user_id: int, token: str, profile: dict[str, Any]) -> None:
    metadata = {
        "login": profile.get("login"),
        "scopes": profile.get("_scopes", ""),
        "token_expires_at": profile.get("_token_expires_at", ""),
        "source": "oauth",
    }
    import json

    ciphertext = encrypt_text(token)
    now = db.iso()
    db.execute(
        "INSERT INTO credentials (user_id, kind, ciphertext, metadata, validated_at, created_at, updated_at) "
        "VALUES (?, 'github_oauth', ?, ?, ?, ?, ?) "
        "ON CONFLICT(user_id, kind) DO UPDATE SET ciphertext = excluded.ciphertext, "
        "metadata = excluded.metadata, validated_at = excluded.validated_at, updated_at = excluded.updated_at",
        (user_id, ciphertext, json.dumps(metadata), now, now, now),
    )


@bp.get("/login")
def login():
    if g.get("user") is not None:
        return redirect(url_for("dashboard.index"))
    return render_template(
        "login.html",
        oauth_configured=current_app.config["GITHUB_CLIENT_ID"] and current_app.config["GITHUB_CLIENT_SECRET"],
        next=request.args.get("next", ""),
    )


@bp.get("/auth/github")
@limiter.limit("30 per minute")
def github_start():
    if not (current_app.config["GITHUB_CLIENT_ID"] and current_app.config["GITHUB_CLIENT_SECRET"]):
        flash("Login GitHub OAuth belum dikonfigurasi oleh administrator.", "error")
        return redirect(url_for("auth.login"))

    state = secrets.token_urlsafe(32)
    session[STATE_SESSION_KEY] = state
    session[NEXT_SESSION_KEY] = _safe_next(request.args.get("next"))
    params = {
        "client_id": current_app.config["GITHUB_CLIENT_ID"],
        "redirect_uri": _callback_url(),
        "scope": current_app.config["GITHUB_OAUTH_SCOPES"],
        "state": state,
        "allow_signup": "true",
    }
    query = "&".join(f"{key}={requests.utils.quote(str(value), safe='')}" for key, value in params.items())
    return redirect(f"{current_app.config['GITHUB_AUTHORIZE_URL']}?{query}")


@bp.get("/auth/github/callback")
@limiter.limit("30 per minute")
def github_callback():
    expected_state = session.pop(STATE_SESSION_KEY, None)
    next_url = session.pop(NEXT_SESSION_KEY, None)
    state = request.args.get("state", "")
    if not expected_state or not secrets.compare_digest(expected_state, state):
        flash("State OAuth tidak valid. Silakan ulangi login.", "error")
        return redirect(url_for("auth.login"))

    error = request.args.get("error")
    if error:
        description = request.args.get("error_description", error)
        flash(f"Login GitHub dibatalkan: {description}", "error")
        return redirect(url_for("auth.login"))

    code = request.args.get("code", "")
    if not code:
        flash("Kode otorisasi GitHub tidak ditemukan.", "error")
        return redirect(url_for("auth.login"))

    try:
        token = exchange_code_for_token(code)
        profile = fetch_github_user(token)
        if not profile.get("id") or not profile.get("login"):
            raise GitHubError("Profil GitHub tidak lengkap.")
        user_id = _upsert_user(profile)
        _store_oauth_credential(user_id, token, profile)
        security.start_user_session(user_id)
        db.add_activity(user_id, "Berhasil login melalui GitHub OAuth.", "success", "auth")
        security.audit("login", f"github:{profile.get('login')}", user_id=user_id)
        scopes = (profile.get("_scopes") or "").split(",")
        scopes = [scope.strip() for scope in scopes if scope.strip()]
        if scopes and "repo" not in scopes:
            flash(
                "Login berhasil, tetapi scope OAuth tidak mencakup 'repo'. "
                "Setujui akses repository agar panel dapat membuat RDP.",
                "warning",
            )
        return redirect(_safe_next(next_url))
    except GitHubError as exc:
        current_app.logger.warning("GitHub OAuth callback failed: %s", exc)
        flash(str(exc), "error")
        return redirect(url_for("auth.login"))
    except Exception:
        current_app.logger.exception("Unexpected OAuth callback failure")
        flash("Terjadi kesalahan saat memproses login GitHub.", "error")
        return redirect(url_for("auth.login"))


@bp.post("/logout")
def logout():
    user_id = g.user["id"] if g.get("user") else None
    if user_id:
        security.audit("logout", "", user_id=user_id)
    security.end_current_session()
    flash("Anda telah logout.", "success")
    return redirect(url_for("auth.login"))


@bp.post("/api/auth/revoke-sessions")
@security.login_required
@limiter.limit("10 per minute")
def revoke_sessions():
    count = security.revoke_other_sessions(g.user["id"])
    db.add_activity(
        g.user["id"],
        f"{count} sesi login lain telah dihentikan.",
        "success",
        "auth",
    )
    security.audit("revoke_other_sessions", f"count={count}")
    return jsonify({"ok": True, "revoked": count, "message": f"{count} sesi lain dihentikan."})
