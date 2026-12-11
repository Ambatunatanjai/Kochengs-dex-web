"""Token autentikasi Kocheng Runner (agent per sesi RDP).

Token plaintext hanya hidup sesaat: disimpan sementara sebagai
ciphertext Fernet sampai provisioning selesai meneruskannya ke runner
sebagai GitHub secret, lalu dibersihkan. Selebihnya hanya hash
SHA-256 di database. Modul ini tidak mengimpor ``web.rdp``/``web.bot``
agar dapat dipakai keduanya tanpa siklus.
"""

from __future__ import annotations

import hashlib
import secrets

from . import db
from .crypto import decrypt_text, encrypt_text


def hash_token(token: str) -> str:
    return hashlib.sha256((token or "").encode("utf-8")).hexdigest()


def verify_token(candidate: str, expected_hash: str) -> bool:
    return secrets.compare_digest(hash_token(candidate or ""), expected_hash or "")


def allocate_token(user_id: int, session_id: int, expires_at: str | None) -> dict:
    """Buat token agent baru untuk satu sesi (menggantikan yang lama)."""
    token = secrets.token_urlsafe(32)
    now = db.iso()
    db.execute(
        "INSERT INTO bot_agent_tokens (session_id, user_id, token_hash, token_ciphertext, status, created_at, expires_at) "
        "VALUES (?, ?, ?, ?, 'active', ?, ?) "
        "ON CONFLICT(session_id) DO UPDATE SET user_id = excluded.user_id, token_hash = excluded.token_hash, "
        "token_ciphertext = excluded.token_ciphertext, status = 'active', revoked_at = NULL, "
        "created_at = excluded.created_at, expires_at = excluded.expires_at",
        (session_id, user_id, hash_token(token), encrypt_text(token), now, expires_at),
    )
    return {"token": token, "token_hash": hash_token(token)}


def token_for_session(session_id: int) -> dict | None:
    return db.query_one("SELECT * FROM bot_agent_tokens WHERE session_id = ?", (session_id,))


def session_token(session_id: int) -> str | None:
    """Dekripsi token sesi untuk provisioning; None bila sudah dibersihkan."""
    row = token_for_session(session_id)
    if row is None or not row["token_ciphertext"]:
        return None
    try:
        return decrypt_text(row["token_ciphertext"])
    except Exception:
        return None


def clear_token(session_id: int) -> None:
    db.execute("UPDATE bot_agent_tokens SET token_ciphertext = NULL WHERE session_id = ?", (session_id,))


def revoke_token(session_id: int) -> bool:
    row = token_for_session(session_id)
    if row is None or row["status"] == "revoked":
        return False
    db.execute(
        "UPDATE bot_agent_tokens SET status = 'revoked', revoked_at = ?, token_ciphertext = NULL "
        "WHERE session_id = ? AND status = 'active'",
        (db.iso(), session_id),
    )
    return True


def lookup_by_token(token: str):
    """Cari token aktif dari plaintext; None bila tak dikenal/dicabut."""
    if not token:
        return None
    row = db.query_one(
        "SELECT t.*, s.status AS session_status, s.expires_at AS session_expires_at "
        "FROM bot_agent_tokens t JOIN rdp_sessions s ON s.id = t.session_id "
        "WHERE t.token_hash = ? AND t.status = 'active'",
        (hash_token(token),),
    )
    return row
