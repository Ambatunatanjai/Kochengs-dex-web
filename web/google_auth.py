"""Login Google OAuth 2.0 (authorization code + verifikasi ID token).

Keamanan:
- state dan nonce acak per login, diverifikasi constant-time;
- ID token diverifikasi tanda tangan RS256 terhadap JWKS resmi Google,
  lalu issuer, audience (client id kita), masa berlaku, nonce, dan
  email_verified diperiksa satu per satu;
- client secret hanya dibaca dari environment, tidak pernah di-hardcode
  maupun dicatat ke log.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from typing import Any

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    request,
    session,
    url_for,
)

from . import db, security
from .auth import NEXT_SESSION_KEY, _safe_next
from .github import GitHubError

bp = Blueprint("google_auth", __name__)

STATE_SESSION_KEY = "google_oauth_state"
NONCE_SESSION_KEY = "google_oauth_nonce"

_jwks_cache: dict[str, Any] = {"keys": {}, "fetched_at": 0.0}


def google_configured() -> bool:
    return bool(current_app.config.get("GOOGLE_CLIENT_ID") and current_app.config.get("GOOGLE_CLIENT_SECRET"))


def _callback_url() -> str:
    configured = current_app.config.get("GOOGLE_OAUTH_CALLBACK_URL")
    if configured:
        return configured
    return url_for("google_auth.google_callback", _external=True)


def _exchange_code_for_token(code: str) -> dict[str, Any]:
    try:
        response = requests.post(
            current_app.config["GOOGLE_TOKEN_URL"],
            data={
                "client_id": current_app.config["GOOGLE_CLIENT_ID"],
                "client_secret": current_app.config["GOOGLE_CLIENT_SECRET"],
                "code": code,
                "grant_type": "authorization_code",
                "redirect_uri": _callback_url(),
            },
            headers={"Accept": "application/json"},
            timeout=20,
        )
    except requests.RequestException as exc:
        current_app.logger.warning("Google token exchange failed: %s", type(exc).__name__)
        raise GitHubError("Tidak dapat menghubungi Google untuk login.") from exc
    if response.status_code >= 400:
        raise GitHubError("Google menolak proses login. Silakan coba lagi.")
    try:
        data = response.json()
    except ValueError as exc:
        raise GitHubError("Respons login Google tidak valid.") from exc
    if not isinstance(data, dict) or not data.get("id_token"):
        raise GitHubError("Google tidak mengembalikan ID token.")
    return data


def _fetch_jwks() -> dict[str, Any]:
    cached = _jwks_cache.get("keys") or {}
    if cached and time.time() - float(_jwks_cache.get("fetched_at", 0)) < 3600:
        return cached
    try:
        response = requests.get(current_app.config["GOOGLE_JWKS_URL"], timeout=20)
        response.raise_for_status()
        payload = response.json()
    except (requests.RequestException, ValueError) as exc:
        raise GitHubError("Tidak dapat memverifikasi kredensial Google.") from exc
    keys = {}
    for jwk in payload.get("keys", []):
        if jwk.get("kid"):
            keys[str(jwk["kid"])] = jwk
    _jwks_cache["keys"] = keys
    _jwks_cache["fetched_at"] = time.time()
    return keys


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _rsa_public_key(jwk: dict[str, Any]):
    def decode_int(value: str) -> int:
        return int.from_bytes(_b64url_decode(value), "big")

    return rsa.RSAPublicNumbers(decode_int(jwk["e"]), decode_int(jwk["n"])).public_key()


def _verify_id_token(id_token: str, expected_nonce: str | None) -> dict[str, Any]:
    """Verifikasi penuh ID token Google. Melempar GitHubError bila tidak valid."""
    parts = id_token.split(".")
    if len(parts) != 3:
        raise GitHubError("ID token Google tidak valid.")
    header_b64, payload_b64, signature_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64))
        claims = json.loads(_b64url_decode(payload_b64))
        signature = _b64url_decode(signature_b64)
    except Exception as exc:
        raise GitHubError("ID token Google tidak valid.") from exc

    if header.get("alg") != "RS256" or not header.get("kid"):
        raise GitHubError("ID token Google tidak valid.")
    jwk = _fetch_jwks().get(str(header["kid"]))
    if jwk is None:
        # kid tidak dikenal: segarkan cache sekali lalu cari lagi.
        _jwks_cache["fetched_at"] = 0.0
        jwk = _fetch_jwks().get(str(header["kid"]))
    if jwk is None:
        raise GitHubError("ID token Google tidak valid.")
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    try:
        _rsa_public_key(jwk).verify(
            signature,
            signing_input,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except InvalidSignature as exc:
        raise GitHubError("ID token Google tidak valid.") from exc

    now = int(time.time())
    issuers = {"https://accounts.google.com", "accounts.google.com"}
    if claims.get("iss") not in issuers:
        raise GitHubError("ID token Google tidak valid.")
    if str(claims.get("aud", "")) != str(current_app.config["GOOGLE_CLIENT_ID"]):
        raise GitHubError("ID token Google tidak valid.")
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or int(exp) <= now:
        raise GitHubError("Sesi login Google telah kedaluwarsa. Silakan login kembali.")
    if expected_nonce and str(claims.get("nonce", "")) != expected_nonce:
        raise GitHubError("ID token Google tidak valid.")
    email = str(claims.get("email", "") or "").strip().lower()
    email_verified = claims.get("email_verified")
    if not email or email_verified not in (True, "true"):
        raise GitHubError("Email Google belum terverifikasi.")
    if not claims.get("sub"):
        raise GitHubError("ID token Google tidak valid.")
    return claims


def _synthetic_github_id(google_sub: str) -> int:
    """github_id NOT NULL pada skema lama: user Google-only mendapat ID
    sintetis unik negatif yang stabil dari sub, sampai GitHub terhubung
    (saat itu diganti ID GitHub asli)."""
    digest = hashlib.sha256(google_sub.encode("utf-8")).digest()
    value = int.from_bytes(digest[:8], "big", signed=True)
    return -abs(value) - 1


def _upsert_google_user(claims: dict[str, Any]) -> int:
    now = db.iso()
    sub = str(claims["sub"])
    email = str(claims.get("email", "")).strip().lower()
    name = str(claims.get("name", "") or email.split("@")[0])
    picture = str(claims.get("picture", "") or "")
    avatar = picture if picture.startswith("https://") else ""

    existing = db.query_one("SELECT * FROM users WHERE google_sub = ?", (sub,))
    if existing is None and email:
        # Email sudah dipakai metode login lain (mis. GitHub): login ke
        # akun yang sama dan tautkan sub Google, jangan buat akun ganda.
        existing = db.query_one(
            "SELECT * FROM users WHERE lower(email) = ?", (email,)
        )
    if existing is not None:
        db.execute(
            "UPDATE users SET google_sub = COALESCE(google_sub, ?), "
            "email = COALESCE(NULLIF(email, ''), ?), last_login_at = ? WHERE id = ?",
            (sub, email, now, existing["id"]),
        )
        security.sync_superadmin_role(int(existing["id"]), email)
        return int(existing["id"])

    github_id = _synthetic_github_id(sub)
    while db.query_one("SELECT 1 AS ok FROM users WHERE github_id = ?", (github_id,)):
        github_id -= 1
    login = "".join(ch if (ch.isalnum() or ch in "-_") else "-" for ch in name.lower()).strip("-") or "pengguna"
    cursor = db.execute(
        "INSERT INTO users (github_id, google_sub, auth_method, login, name, email, avatar_url, created_at, last_login_at) "
        "VALUES (?, ?, 'google', ?, ?, ?, ?, ?, ?)",
        (github_id, sub, login[:60], name[:120], email, avatar, now, now),
    )
    user_id = int(cursor.lastrowid)
    security.sync_superadmin_role(user_id, email)
    return user_id


@bp.get("/auth/google")
def google_start():
    if not google_configured():
        flash("Login Google belum dikonfigurasi oleh administrator.", "error")
        return redirect(url_for("auth.login"))
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    session[STATE_SESSION_KEY] = state
    session[NONCE_SESSION_KEY] = nonce
    session[NEXT_SESSION_KEY] = _safe_next(request.args.get("next"))
    params = {
        "client_id": current_app.config["GOOGLE_CLIENT_ID"],
        "redirect_uri": _callback_url(),
        "response_type": "code",
        "scope": current_app.config["GOOGLE_OAUTH_SCOPES"],
        "state": state,
        "nonce": nonce,
        "prompt": "select_account",
    }
    query = "&".join(f"{key}={requests.utils.quote(str(value), safe='')}" for key, value in params.items())
    return redirect(f"{current_app.config['GOOGLE_AUTHORIZE_URL']}?{query}")


@bp.get("/auth/google/callback")
def google_callback():
    expected_state = session.pop(STATE_SESSION_KEY, None)
    expected_nonce = session.pop(NONCE_SESSION_KEY, None)
    next_url = session.pop(NEXT_SESSION_KEY, None)
    state = request.args.get("state", "")
    if not expected_state or not secrets.compare_digest(expected_state, state):
        flash("State OAuth tidak valid. Silakan ulangi login.", "error")
        return redirect(url_for("auth.login"))
    if request.args.get("error"):
        flash("Login Google dibatalkan.", "error")
        return redirect(url_for("auth.login"))
    code = request.args.get("code", "")
    if not code:
        flash("Kode otorisasi Google tidak ditemukan.", "error")
        return redirect(url_for("auth.login"))
    try:
        token_data = _exchange_code_for_token(code)
        claims = _verify_id_token(str(token_data["id_token"]), expected_nonce)
        user_id = _upsert_google_user(claims)
        user_row = db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
        if security.is_banned(user_row):
            session["account_banned"] = "1"
            flash("Akun ini dibatasi oleh administrator. Hubungi dukungan untuk informasi lebih lanjut.", "error")
            return redirect(url_for("auth.login"))
        security.start_user_session(user_id)
        db.add_activity(user_id, "Berhasil login melalui Google.", "success", "auth")
        security.audit("login", f"google:{claims.get('email', '')}", user_id=user_id)
        return redirect(_safe_next(next_url))
    except GitHubError as exc:
        current_app.logger.warning("Google OAuth callback failed: %s", exc)
        flash(str(exc), "error")
        return redirect(url_for("auth.login"))
    except Exception:
        current_app.logger.exception("Unexpected Google OAuth callback failure")
        flash("Terjadi kesalahan saat memproses login Google.", "error")
        return redirect(url_for("auth.login"))
