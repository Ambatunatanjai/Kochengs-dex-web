"""Entry point Kochengsdex Web Control Panel.

Jalankan untuk development:
    python app.py

Production: gunakan wsgi:app dengan gunicorn (lihat docs/DEPLOYMENT.md).
"""

from __future__ import annotations

import os
import sys

from web import create_app


def _load_app():
    try:
        return create_app()
    except RuntimeError as exc:
        print("\n[Kochengsdex] Aplikasi tidak dapat dimulai:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        print(
            "\nLangkah cepat:\n"
            "  1. copy .env.example .env  (Windows) / cp .env.example .env\n"
            '  2. python -c "from cryptography.fernet import Fernet; import secrets; '
            "print('SECRET_KEY=' + secrets.token_urlsafe(48)); "
            "print('ENCRYPTION_KEY=' + Fernet.generate_key().decode())\" >> .env\n"
            "  3. Isi GITHUB_CLIENT_ID dan GITHUB_CLIENT_SECRET.\n",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc


app = _load_app()


if __name__ == "__main__":
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "5000"))
    debug = os.getenv("FLASK_DEBUG", "0").strip().lower() in {"1", "true", "yes"}
    app.run(host=host, port=port, debug=debug, use_reloader=debug)
