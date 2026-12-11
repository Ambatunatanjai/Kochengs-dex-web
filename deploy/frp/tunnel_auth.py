#!/usr/bin/env python3
"""Plugin otorisasi tunnel FRPS per sesi (HTTP plugin FRP).

FRPS memanggil plugin ini pada operasi Login dan NewProxy. Plugin
memeriksa terhadap database panel (tabel gateway_tunnels):

- tunnel_token pada metadatas FRPC cocok dengan token_hash sesi
  (token bersama FRPS saja tidak cukup untuk mengklaim proxy),
- proxy_name harus sama dengan tunnel_id alokasi,
- remote_port harus sama dengan port yang dialokasikan panel,
- status tunnel harus allocated/active dan belum kedaluwarsa.

Keputusan menolak bersifat fail-closed: database tidak terbaca atau
data tidak cocok berarti proxy ditolak. Token tidak pernah dicatat
ke log; hanya nama proxy, port, dan alasan penolakan umum.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_DB_PATH = "/var/lib/kochengsdex/kochengsdex.sqlite3"


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _hash_token(token: str) -> str:
    return hashlib.sha256((token or "").encode("utf-8")).hexdigest()


def _lookup(db_path: str, tunnel_id: str) -> dict | None:
    connection = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=3)
    connection.row_factory = sqlite3.Row
    try:
        row = connection.execute(
            "SELECT tunnel_id, gateway_port, token_hash, status, expires_at FROM gateway_tunnels WHERE tunnel_id = ?",
            (tunnel_id,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        connection.close()


def _check_metas(metas: dict, db_path: str, proxy_name: str | None = None, remote_port=None) -> tuple[bool, str]:
    tunnel_id = str(metas.get("tunnel_id") or "")
    token = str(metas.get("tunnel_token") or "")
    if not tunnel_id or not token:
        return False, "tunnel metadata missing"
    if proxy_name is not None and proxy_name != tunnel_id:
        return False, "proxy name does not match tunnel"
    try:
        row = _lookup(db_path, tunnel_id)
    except Exception as exc:  # jangan log token; path database boleh dicatat untuk diagnosis
        print(f"tunnel-auth store error: {type(exc).__name__}: {exc}", flush=True)
        return False, "tunnel store unavailable"
    if row is None:
        return False, "unknown tunnel"
    if row["status"] not in ("allocated", "active"):
        return False, "tunnel not active"
    if not secrets.compare_digest(_hash_token(token), str(row["token_hash"] or "")):
        return False, "tunnel token mismatch"
    if remote_port is not None:
        try:
            if int(remote_port) != int(row["gateway_port"]):
                return False, "remote port mismatch"
        except (TypeError, ValueError):
            return False, "remote port invalid"
    expires = _parse_time(row.get("expires_at"))
    if expires is not None and expires <= datetime.now(timezone.utc):
        return False, "tunnel expired"
    return True, ""


def authorize_login(content: dict, db_path: str) -> tuple[bool, str]:
    metas = content.get("metas") or content.get("metadatas") or {}
    return _check_metas(metas, db_path)


def authorize_new_proxy(content: dict, db_path: str) -> tuple[bool, str]:
    if str(content.get("proxy_type") or "") != "tcp":
        return False, "only tcp proxies are allowed"
    user = content.get("user") or {}
    metas = user.get("metas") or user.get("metadatas") or content.get("metas") or {}
    return _check_metas(
        metas,
        db_path,
        proxy_name=str(content.get("proxy_name") or ""),
        remote_port=content.get("remote_port"),
    )


def handle_payload(payload: dict, db_path: str) -> dict:
    op = str(payload.get("op") or "")
    content = payload.get("content") or {}
    if op == "Login":
        allowed, reason = authorize_login(content, db_path)
    elif op == "NewProxy":
        allowed, reason = authorize_new_proxy(content, db_path)
    else:
        allowed, reason = False, "unsupported plugin operation"
    print(
        f"tunnel-auth op={op} proxy={content.get('proxy_name') or '-'} "
        f"port={content.get('remote_port') or '-'} decision={'allow' if allowed else 'reject'} reason={reason or '-'}",
        flush=True,
    )
    return {"reject": not allowed, "rejectReason": reason, "unchange": True}


def make_handler(db_path: str):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            raw = self.rfile.read(length) if length > 0 else b""
            try:
                payload = json.loads(raw.decode("utf-8", "replace") or "{}")
            except (ValueError, UnicodeDecodeError):
                payload = {}
            if not isinstance(payload, dict):
                payload = {}
            response = handle_payload(payload, db_path)
            body = json.dumps(response).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # journald cukup; jangan log payload
            pass

    return Handler


def main() -> None:
    db_path = os.getenv("GATEWAY_DB_PATH", DEFAULT_DB_PATH)
    addr = os.getenv("TUNNEL_AUTH_ADDR", "127.0.0.1")
    port = int(os.getenv("TUNNEL_AUTH_PORT", "9009"))
    server = ThreadingHTTPServer((addr, port), make_handler(db_path))
    print(f"frps-tunnel-auth listening on {addr}:{port} db={db_path}", file=sys.stderr, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
