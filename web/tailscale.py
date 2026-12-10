"""Validasi Tailscale auth key.

Catatan penting: Tailscale tidak menyediakan endpoint publik untuk memvalidasi
auth key tanpa memakainya untuk bergabung ke tailnet. Karena itu panel
memeriksa format kunci, memastikan kunci bukan API key, dan memeriksa
keterjangkauan server Tailscale. Verifikasi penuh terjadi saat runner RDP
bergabung ke tailnet (langkah "Joining your Tailscale network").
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

import requests

AUTH_KEY_RE = re.compile(r"^tskey-auth-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*$")
CONTROL_PLANE_URL = "https://controlplane.tailscale.com/"
PACKAGES_URL = "https://pkgs.tailscale.com/stable/"
MIN_KEY_LENGTH = 16


def _check(name: str, ok: bool, message: str) -> dict:
    return {"name": name, "ok": bool(ok), "message": message}


def validate_auth_key(key: str, check_network: bool = True) -> dict:
    """Validasi auth key.

    ``valid`` hanya ditentukan oleh format/identitas kunci. Keterjangkauan
    server Tailscale dilaporkan terpisah sebagai ``network_ok`` karena
    kegagalan jaringan dari server panel bukan bukti kunci tidak valid —
    kunci format-valid tetap boleh disimpan dan keanggotaan tailnet
    diverifikasi saat runner bergabung pada workflow.
    """
    key = (key or "").strip()
    checks: list[dict] = []

    if not key:
        return {
            "valid": False,
            "network_ok": None,
            "checks": [_check("format", False, "Tailscale auth key belum diisi.")],
            "message": "Tailscale auth key belum diisi.",
        }

    if key.startswith("tskey-api-"):
        checks.append(
            _check(
                "format",
                False,
                "Ini terlihat seperti API key, bukan auth key. Buat auth key di "
                "Tailscale Admin Console > Settings > Keys > Generate auth key.",
            )
        )
    elif not key.startswith("tskey-auth-"):
        checks.append(
            _check(
                "format",
                False,
                "Auth key harus diawali 'tskey-auth-'. Salin ulang dari Tailscale Admin Console.",
            )
        )
    elif not AUTH_KEY_RE.match(key):
        checks.append(
            _check(
                "format",
                False,
                "Format auth key tidak valid. Pastikan tidak ada spasi atau karakter tambahan.",
            )
        )
    elif len(key) < MIN_KEY_LENGTH:
        checks.append(_check("format", False, "Auth key terlalu pendek. Salin ulang kunci lengkap."))
    else:
        checks.append(_check("format", True, "Format auth key valid (tskey-auth-...)."))

    network_ok: bool | None = None
    if check_network and not any(not item["ok"] for item in checks):

        def _probe(url: str, label: str) -> dict:
            try:
                response = requests.get(url, timeout=5, allow_redirects=True)
                reachable = response.status_code < 500
                return _check(
                    label[0],
                    reachable,
                    f"{label[1]} {'terjangkau' if reachable else 'merespons dengan error'} "
                    f"(HTTP {response.status_code}).",
                )
            except requests.RequestException:
                return _check(label[0], False, f"{label[1]} tidak dapat dijangkau dari server ini.")

        probes = [
            ("control-plane", CONTROL_PLANE_URL, "Tailscale coordination server"),
            ("packages", PACKAGES_URL, "Server paket Tailscale"),
        ]
        # Kedua server dicek paralel agar tombol Uji selesai dalam ~5 detik,
        # bukan menunggu dua timeout berurutan.
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda item: _probe(item[1], (item[0], item[2])), probes))
        checks.extend(results)
        network_ok = all(item["ok"] for item in results)

    format_ok = bool(checks) and checks[0]["ok"]
    valid = format_ok
    if valid and network_ok is False:
        message = (
            "Format auth key valid, tetapi server Tailscale tidak dapat dijangkau dari "
            "server panel. Kunci tetap dapat disimpan; keanggotaan tailnet akan "
            "diverifikasi saat sesi RDP dimulai."
        )
    elif valid:
        message = (
            "Auth key lolos validasi format dan server Tailscale dapat dijangkau. "
            "Verifikasi keanggotaan tailnet dilakukan saat sesi RDP dimulai."
        )
    else:
        failed = next((item for item in checks if not item["ok"]), None)
        message = failed["message"] if failed else "Auth key tidak valid."

    return {"valid": valid, "network_ok": network_ok, "checks": checks, "message": message}
