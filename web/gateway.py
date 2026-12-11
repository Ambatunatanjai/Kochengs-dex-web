"""Public VPS Gateway (FRP): alokasi port publik unik per sesi RDP.

Mode gateway meneruskan port RDP runner (3389) melalui FRPC pada runner
ke FRPS pada VPS publik. Setiap sesi aktif mendapat:

- satu port publik unik dari rentang yang dikonfigurasi,
- satu tunnel_id/proxy_name acak,
- satu token sesi acak (hanya hash SHA-256 yang disimpan permanen;
  ciphertext Fernet disimpan sementara sampai provisioning selesai
  lalu dibersihkan).

Token bersama FRPS (``FRP_TOKEN``) hanya dipakai untuk login FRPC ke
FRPS. Plugin ``frps-tunnel-auth`` pada VPS memeriksa token sesi, nama
proxy, port, dan masa berlaku terhadap tabel ``gateway_tunnels``
sebelum proxy TCP diizinkan mengikat port publik, sehingga pemilik
sesi tidak dapat mengklaim tunnel/port milik sesi lain hanya dengan
token bersama.

Modul ini tidak mengimpor ``web.rdp`` (menghindari siklus); pemanggil
menerjemahkan :class:`GatewayError` menjadi error konfigurasi sesi.
"""

from __future__ import annotations

import hashlib
import secrets
import socket
from datetime import timedelta
from typing import Any

from flask import current_app

from . import db
from .crypto import decrypt_text, encrypt_text

MODE_TAILSCALE = "tailscale"
MODE_GATEWAY = "gateway"
CONNECTION_MODES = (MODE_TAILSCALE, MODE_GATEWAY)

MODE_LABELS = {
    MODE_TAILSCALE: "Tailscale",
    MODE_GATEWAY: "Public VPS Gateway",
}

# Port yang baru dilepas tidak langsung dipakai ulang: FRPC sesi lama
# membutuhkan waktu untuk benar-benar putus dari FRPS, dan memakai ulang
# port yang masih terikat proxy lama akan gagal di sisi FRPS.
PORT_REUSE_GRACE_SECONDS = 120


class GatewayError(RuntimeError):
    """Gateway belum dikonfigurasi atau alokasi port tidak tersedia."""


def normalize_mode(value: Any, default: str | None = MODE_TAILSCALE) -> str | None:
    """Normalisasi nilai mode dari klien/DB; None bila tidak dikenal."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    mode = str(value).strip().lower()
    if mode in ("public", "public_vps", "vps", "frp"):
        mode = MODE_GATEWAY
    if mode in CONNECTION_MODES:
        return mode
    return None


def mode_label(mode: str | None) -> str:
    return MODE_LABELS.get(normalize_mode(mode) or "", "Tailscale")


def _cfg(name: str, default):
    try:
        return current_app.config.get(name, default)
    except Exception:
        return default


def port_range() -> tuple[int, int]:
    low = int(_cfg("GATEWAY_PORT_MIN", 20000) or 20000)
    high = int(_cfg("GATEWAY_PORT_MAX", 20099) or 20099)
    low = max(1024, min(low, 65535))
    high = max(low, min(high, 65535))
    return low, high


def public_host() -> str:
    return str(_cfg("GATEWAY_PUBLIC_HOST", "") or "").strip()


def bind_port() -> int:
    try:
        return int(_cfg("GATEWAY_BIND_PORT", 7000) or 7000)
    except (TypeError, ValueError):
        return 7000


def shared_token() -> str:
    return str(_cfg("FRP_TOKEN", "") or "")


def is_configured() -> bool:
    low, high = port_range()
    return bool(public_host()) and bool(shared_token()) and high >= low


def require_configured() -> None:
    """Pastikan mode gateway benar-benar dapat dipakai sebelum START."""
    if is_configured():
        return
    missing = []
    if not public_host():
        missing.append("GATEWAY_PUBLIC_HOST")
    if not shared_token():
        missing.append("FRP_TOKEN")
    raise GatewayError(
        "Public VPS Gateway belum dikonfigurasi administrator"
        + (f" (kurang: {', '.join(missing)})" if missing else "")
        + ". Gunakan mode Tailscale atau hubungi administrator."
    )


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_token(candidate: str, expected_hash: str) -> bool:
    """Perbandingan konstan-waktu untuk plugin/verifikasi lokal."""
    return secrets.compare_digest(hash_token(candidate or ""), expected_hash or "")


def tunnel_for_session(session_id: int):
    return db.query_one("SELECT * FROM gateway_tunnels WHERE session_id = ?", (session_id,))


def allocate_tunnel(user_id: int, session_id: int, expires_at: str | None) -> dict[str, Any]:
    """Alokasikan port publik unik untuk satu sesi (transaksi atomik).

    Mengembalikan dict berisi token sesi plaintext yang HANYA boleh
    diteruskan sekali ke runner sebagai secret; tidak dicatat ke log.
    """
    require_configured()
    low, high = port_range()
    tunnel_id = "ks_" + secrets.token_hex(8)
    token = secrets.token_urlsafe(32)
    now = db.utcnow()
    grace_cutoff = db.iso(now - timedelta(seconds=PORT_REUSE_GRACE_SECONDS))
    connection = db.get_db()
    connection.execute("BEGIN IMMEDIATE")
    try:
        busy = {
            int(row[0])
            for row in connection.execute(
                "SELECT gateway_port FROM gateway_tunnels WHERE status IN ('allocated', 'active') "
                "UNION ALL "
                "SELECT gateway_port FROM gateway_tunnels WHERE status = 'released' "
                "AND released_at IS NOT NULL AND released_at >= ?",
                (grace_cutoff,),
            ).fetchall()
        }
        chosen = next((port for port in range(low, high + 1) if port not in busy), None)
        if chosen is None:
            raise GatewayError(
                f"Semua port Public VPS Gateway ({low}-{high}) sedang dipakai sesi lain. "
                "Coba lagi setelah sesi lain berhenti."
            )
        connection.execute(
            "INSERT INTO gateway_tunnels (tunnel_id, user_id, session_id, gateway_port, proxy_name, "
            "token_hash, token_ciphertext, status, allocated_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 'allocated', ?, ?)",
            (
                tunnel_id,
                int(user_id),
                int(session_id),
                chosen,
                tunnel_id,
                hash_token(token),
                encrypt_text(token),
                db.iso(now),
                expires_at,
            ),
        )
        tunnel_row_id = connection.execute("SELECT last_insert_rowid()").fetchone()[0]
        connection.commit()
    except Exception:
        connection.rollback()
        raise

    db.execute(
        "UPDATE rdp_sessions SET gateway_port = ?, gateway_tunnel_id = ?, gateway_status = 'allocated', "
        "gateway_error = NULL WHERE id = ?",
        (chosen, tunnel_id, session_id),
    )
    return {
        "id": int(tunnel_row_id),
        "tunnel_id": tunnel_id,
        "proxy_name": tunnel_id,
        "gateway_port": chosen,
        "token": token,
        "token_hash": hash_token(token),
    }


def session_tunnel_token(session_id: int) -> str | None:
    """Dekripsi token sesi untuk provisioning; None bila sudah dibersihkan."""
    row = tunnel_for_session(session_id)
    if row is None or not row["token_ciphertext"]:
        return None
    try:
        return decrypt_text(row["token_ciphertext"])
    except Exception:
        return None


def clear_tunnel_token(session_id: int) -> None:
    """Hapus ciphertext token sesi setelah diteruskan ke runner."""
    db.execute("UPDATE gateway_tunnels SET token_ciphertext = NULL WHERE session_id = ?", (session_id,))


def set_gateway_status(
    session_id: int, status: str, tunnel_status: str | None = None, error: str | None = None
) -> None:
    db.execute(
        "UPDATE rdp_sessions SET gateway_status = ?, gateway_error = ? WHERE id = ?",
        (status, (error or "")[:500] or None, session_id),
    )
    if tunnel_status:
        db.execute("UPDATE gateway_tunnels SET status = ? WHERE session_id = ?", (tunnel_status, session_id))


def update_tunnel_expiry(session_id: int, expires_at: str | None) -> None:
    if expires_at:
        db.execute("UPDATE gateway_tunnels SET expires_at = ? WHERE session_id = ?", (expires_at, session_id))


def release_tunnel(session_id: int) -> bool:
    """Lepaskan alokasi port sesi. Idempotent; True bila ada yang dilepas."""
    row = tunnel_for_session(session_id)
    if row is None:
        return False
    if row["status"] == "released":
        db.execute(
            "UPDATE rdp_sessions SET gateway_status = 'released' WHERE id = ? AND gateway_status != 'none'",
            (session_id,),
        )
        return False
    db.execute(
        "UPDATE gateway_tunnels SET status = 'released', released_at = ?, token_ciphertext = NULL "
        "WHERE session_id = ? AND status IN ('allocated', 'active')",
        (db.iso(), session_id),
    )
    db.execute(
        "UPDATE rdp_sessions SET gateway_status = 'released' WHERE id = ? AND gateway_status != 'none'",
        (session_id,),
    )
    return True


def release_stale_tunnels() -> int:
    """Lepaskan tunnel milik sesi yang sudah terminal (pengaman scheduler).

    Sesi terminal normal sudah melepas tunnel pada jalur lifecyclenya;
    fungsi ini menutup celah sesi yang berakhir lewat jalur tak terduga
    (mis. proses panel mati) agar port tidak terkunci selamanya.
    """
    rows = db.query_all(
        "SELECT t.session_id FROM gateway_tunnels t JOIN rdp_sessions s ON s.id = t.session_id "
        "WHERE t.status IN ('allocated', 'active') "
        "AND (s.status IN ('completed', 'cancelled', 'expired') "
        "OR (s.expires_at IS NOT NULL AND s.expires_at <= ? AND s.status NOT IN "
        "('provisioning', 'cancelling', 'queued', 'requested', 'pending', 'in_progress', 'waiting')))",
        (db.iso(),),
    )
    released = 0
    for row in rows:
        if release_tunnel(int(row["session_id"])):
            released += 1
    return released


def probe_gateway_port(port: int) -> bool:
    """Probe TCP dari host panel ke endpoint publik sesi.

    Panel produksi berjalan pada VPS yang sama dengan FRPS, jadi probe
    default ke loopback membuktikan FRPS meneruskan koneksi ke FRPC
    dan RDP runner menerima TCP. Koneksi ditutup segera setelah
    terhubung; tidak ada data yang dikirim.
    """
    if not port:
        return False
    host = str(_cfg("GATEWAY_PROBE_HOST", "127.0.0.1") or "127.0.0.1")
    timeout = float(_cfg("GATEWAY_PROBE_TIMEOUT_SECONDS", 3) or 3)
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def gateway_payload() -> dict[str, Any]:
    """Info gateway aman untuk dashboard (tanpa token apa pun)."""
    low, high = port_range()
    return {
        "configured": is_configured(),
        "public_host": public_host() or None,
        "bind_port": bind_port(),
        "port_min": low,
        "port_max": high,
    }
