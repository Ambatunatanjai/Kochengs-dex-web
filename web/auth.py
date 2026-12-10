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
from .github import USER_AGENT, GitHubClient, GitHubError

bp = Blueprint("auth", __name__)

STATE_SESSION_KEY = "oauth_state"
NEXT_SESSION_KEY = "oauth_next"
PURPOSE_SESSION_KEY = "oauth_purpose"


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


def _safe_avatar_url(value: Any) -> str | None:
    """Hanya URL gambar HTTPS yang disimpan sebagai avatar."""
    if isinstance(value, str) and value.startswith("https://"):
        return value
    return None


def _upsert_user(profile: dict[str, Any]) -> int:
    profile["avatar_url"] = _safe_avatar_url(profile.get("avatar_url"))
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
        security.sync_superadmin_role(int(existing["id"]), profile.get("_email"))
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
    user_id = int(cursor.lastrowid)
    security.sync_superadmin_role(user_id, profile.get("_email"))
    return user_id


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


def _render_auth_page(register_mode: bool = False):
    return render_template(
        "login.html",
        oauth_configured=current_app.config["GITHUB_CLIENT_ID"] and current_app.config["GITHUB_CLIENT_SECRET"],
        google_configured=bool(
            current_app.config.get("GOOGLE_CLIENT_ID") and current_app.config.get("GOOGLE_CLIENT_SECRET")
        ),
        banned_notice=session.get("account_banned") == "1",
        register_mode=register_mode,
        next=request.args.get("next", ""),
    )


@bp.get("/login")
def login():
    if g.get("user") is not None:
        return redirect(url_for("dashboard.index"))
    return _render_auth_page(register_mode=False)


@bp.get("/register")
def register():
    # Aplikasi ini OAuth-only (tidak ada kata sandi): halaman registrasi
    # adalah halaman yang sama dengan mode buat-akun. Akun untuk user
    # baru dibuat otomatis pada callback OAuth (GitHub maupun Google).
    if g.get("user") is not None:
        return redirect(url_for("dashboard.index"))
    return _render_auth_page(register_mode=True)


@bp.get("/auth/github")
@limiter.limit("30 per minute")
def github_start():
    if not (current_app.config["GITHUB_CLIENT_ID"] and current_app.config["GITHUB_CLIENT_SECRET"]):
        flash("Login GitHub OAuth belum dikonfigurasi oleh administrator.", "error")
        return redirect(url_for("auth.login"))

    state = secrets.token_urlsafe(32)
    session[STATE_SESSION_KEY] = state
    # Mode link: pengguna yang sudah login (terutama Google) menautkan
    # GitHub ke akun yang sedang masuk, bukan mengganti sesi. Dipicu
    # eksplisit via ?link=1 atau otomatis untuk pengguna Google yang
    # belum memiliki kredensial GitHub.
    link_mode = request.args.get("link") == "1"
    if g.get("user") is not None:
        row = g.user
        try:
            auth_method = str(row["auth_method"] or "github")
        except Exception:
            auth_method = "github"
        if auth_method == "google" and not security.has_github_credential(int(row["id"])):
            link_mode = True
    session[PURPOSE_SESSION_KEY] = "link" if link_mode else "login"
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


def _link_github_to_current_user(token: str, profile: dict[str, Any]) -> str | None:
    """Tautkan akun GitHub hasil OAuth ke pengguna yang sedang login.
    Mengembalikan pesan error atau None bila berhasil."""
    user = g.get("user")
    if user is None:
        return "Sesi login berakhir. Silakan login kembali lalu hubungkan GitHub."
    user_id = int(user["id"])
    github_id = profile.get("id")
    if github_id:
        conflict = db.query_one(
            "SELECT id FROM users WHERE github_id = ? AND id != ?", (github_id, user_id)
        )
        if conflict is not None:
            return "Akun GitHub tersebut sudah terhubung ke akun Kochengsdex lain."
    _store_oauth_credential(user_id, token, profile)
    if github_id:
        db.execute(
            "UPDATE users SET github_login = ?, "
            "github_id = CASE WHEN github_id < 0 THEN ? ELSE github_id END, "
            "email = COALESCE(NULLIF(email, ''), ?), "
            "avatar_url = CASE WHEN avatar_url IS NULL OR avatar_url = '' THEN ? ELSE avatar_url END "
            "WHERE id = ?",
            (
                profile.get("login"),
                github_id,
                profile.get("_email"),
                _safe_avatar_url(profile.get("avatar_url")),
                user_id,
            ),
        )
    else:
        db.execute(
            "UPDATE users SET github_login = ?, "
            "avatar_url = CASE WHEN avatar_url IS NULL OR avatar_url = '' THEN ? ELSE avatar_url END "
            "WHERE id = ?",
            (profile.get("login"), _safe_avatar_url(profile.get("avatar_url")), user_id),
        )
    db.add_activity(user_id, f"GitHub terhubung melalui OAuth (@{profile.get('login')}).", "success", "auth")
    security.audit("github_linked_oauth", f"github:{profile.get('login')}", user_id=user_id)
    return None


@bp.get("/auth/github/callback")
@limiter.limit("30 per minute")
def github_callback():
    expected_state = session.pop(STATE_SESSION_KEY, None)
    next_url = session.pop(NEXT_SESSION_KEY, None)
    purpose = session.pop(PURPOSE_SESSION_KEY, "login")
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
        if purpose == "link":
            error_message = _link_github_to_current_user(token, profile)
            if error_message:
                flash(error_message, "error")
                return redirect(url_for("auth.connect_github"))
            flash("GitHub berhasil terhubung ke akun Anda.", "success")
            return redirect(url_for("dashboard.dashboard"))
        user_id = _upsert_user(profile)
        user_row = db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
        if security.is_banned(user_row):
            session["account_banned"] = "1"
            flash("Akun ini dibatasi oleh administrator. Hubungi dukungan untuk informasi lebih lanjut.", "error")
            return redirect(url_for("auth.login"))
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


def _credential_info(user_id: int, kind: str) -> dict[str, Any]:
    row = db.query_one("SELECT metadata FROM credentials WHERE user_id = ? AND kind = ?", (user_id, kind))
    if row is None:
        return {}
    try:
        import json as _json

        return _json.loads(row["metadata"] or "{}")
    except (ValueError, TypeError):
        return {}


@bp.get("/connect-github")
@security.login_required
def connect_github():
    user_id = int(g.user["id"])
    oauth_info = _credential_info(user_id, "github_oauth")
    pat_info = _credential_info(user_id, "github_pat")
    already = bool(oauth_info or pat_info)
    return render_template(
        "connect_github.html",
        already_connected=already,
        oauth_login=oauth_info.get("login"),
        pat_login=pat_info.get("login"),
        oauth_configured=bool(
            current_app.config["GITHUB_CLIENT_ID"] and current_app.config["GITHUB_CLIENT_SECRET"]
        ),
        active_page="settings",
    )


@bp.post("/connect-github/pat")
@security.login_required
@limiter.limit("6 per minute")
def connect_github_pat():
    import json as _json

    user_id = int(g.user["id"])
    token = str(request.form.get("github_token", "") or "").strip()
    if not token:
        flash("Personal Access Token wajib diisi.", "error")
        return redirect(url_for("auth.connect_github"))
    try:
        client = GitHubClient(token, api_url=current_app.config["GITHUB_API_URL"])
        info = client.check_token()
    except GitHubError:
        # Pesan generik: tidak membedakan token invalid vs error jaringan
        # dengan detail, dan token tidak pernah masuk log/pesan.
        current_app.logger.warning("GitHub PAT connection validation failed for user_id=%s", user_id)
        flash("Token tidak valid atau tidak dapat diverifikasi ke GitHub API. Periksa kembali token Anda.", "error")
        return redirect(url_for("auth.connect_github"))
    scopes = [scope.strip() for scope in (info.get("scopes") or "").split(",") if scope.strip()]
    if scopes and not {"repo", "workflow"}.issubset(set(scopes)):
        flash(
            "Token valid, tetapi izinnya belum mencakup scope 'repo' dan 'workflow' yang dibutuhkan panel.",
            "error",
        )
        return redirect(url_for("auth.connect_github"))
    github_id = info.get("id")
    if github_id:
        conflict = db.query_one(
            "SELECT id FROM users WHERE github_id = ? AND id != ?", (github_id, user_id)
        )
        if conflict is not None:
            flash("Akun GitHub tersebut sudah terhubung ke akun Kochengsdex lain.", "error")
            return redirect(url_for("auth.connect_github"))
    metadata = {
        "login": info.get("login"),
        "scopes": info.get("scopes", ""),
        "token_expires_at": info.get("token_expires_at", ""),
        "source": "pat_connect",
    }
    now = db.iso()
    db.execute(
        "INSERT INTO credentials (user_id, kind, ciphertext, metadata, validated_at, created_at, updated_at) "
        "VALUES (?, 'github_pat', ?, ?, ?, ?, ?) "
        "ON CONFLICT(user_id, kind) DO UPDATE SET ciphertext = excluded.ciphertext, "
        "metadata = excluded.metadata, validated_at = excluded.validated_at, updated_at = excluded.updated_at",
        (user_id, encrypt_text(token), _json.dumps(metadata), now, now, now),
    )
    if github_id:
        db.execute(
            "UPDATE users SET github_login = ?, "
            "github_id = CASE WHEN github_id < 0 THEN ? ELSE github_id END, "
            "avatar_url = CASE WHEN avatar_url IS NULL OR avatar_url = '' THEN ? ELSE avatar_url END "
            "WHERE id = ?",
            (info.get("login"), github_id, _safe_avatar_url(info.get("avatar_url")), user_id),
        )
    elif info.get("login"):
        db.execute(
            "UPDATE users SET github_login = ?, "
            "avatar_url = CASE WHEN avatar_url IS NULL OR avatar_url = '' THEN ? ELSE avatar_url END "
            "WHERE id = ?",
            (info.get("login"), _safe_avatar_url(info.get("avatar_url")), user_id),
        )
    db.add_activity(user_id, f"GitHub terhubung melalui Personal Access Token (@{info.get('login')}).", "success", "auth")
    security.audit("github_linked_pat", f"github:{info.get('login')}", user_id=user_id)
    flash("GitHub berhasil terhubung melalui Personal Access Token.", "success")
    return redirect(url_for("dashboard.dashboard"))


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
