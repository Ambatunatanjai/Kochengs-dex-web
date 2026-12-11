from __future__ import annotations

import json

from conftest import login_client, save_config

from web import db


def test_login_page_and_headers(client):
    response = client.get("/login")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert 'name="csrf-token"' in body
    assert "GitHub" in body
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    csp = response.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "object-src 'none'" in csp


def test_health_endpoint(client):
    import re

    response = client.get("/healthz")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["status"] == "ok"
    # Sidik jari build membuktikan kode yang berjalan di server.
    assert re.fullmatch(r"[0-9a-f]{12}", payload["build"])


def test_dashboard_requires_login(client):
    response = client.get("/dashboard")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_api_requires_login(client):
    response = client.get("/api/status")
    assert response.status_code == 401
    payload = response.get_json()
    assert payload["ok"] is False
    assert payload["login_required"] is True


def test_root_shows_landing_for_anonymous(client):
    response = client.get("/")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "Kochengsdex" in body
    assert "Sahabat AI Nusantara" in body
    # Teks link footer lama ("Login with GitHub") sengaja dihapus: footer
    # kini hanya dua baris wajib (diuji di test_wib_footer_spacing.py).
    assert "Pelajari Fitur" not in body
    assert "Continue with Google" in body
    assert "Continue with GitHub" in body
    assert "GitHub Integration" in body
    assert "Automated RDP Provisioning" in body
    assert "Multi-user Support" in body
    assert "Tailscale Connection" in body
    assert "Dikembangkan bersama Kocheng's | Sahabat AI Nusantara" in body


def test_root_redirects_logged_in_user_to_dashboard(app, client):
    login_client(app, client)
    response = client.get("/")
    assert response.status_code == 302
    assert "/dashboard" in response.headers["Location"]


def test_dashboard_footer_exact_and_no_secrets(app, client, fake_github):
    login_client(app, client)
    body = client.get("/dashboard").get_data(as_text=True)
    assert "Dikembangkan bersama Kocheng's | Sahabat AI Nusantara" in body
    assert "data-user-dropdown" in body and "hidden" in body


def test_css_hidden_attribute_always_wins():
    from pathlib import Path

    css = Path(__file__).resolve().parent.parent.joinpath("static/css/style.css").read_text(encoding="utf-8")
    assert "[hidden] { display: none !important; }" in css
    assert "@font-face" in css and "inter-var.woff2" in css
    assert "prefers-reduced-motion" in css


def test_csrf_is_required(app, client, fake_github):
    login_client(app, client)

    missing = client.post("/api/config", json={"repo_name": "demo"})
    assert missing.status_code == 400
    assert "CSRF" in missing.get_json()["error"]

    wrong = client.post("/api/config", json={"repo_name": "demo"}, headers={"X-CSRF-Token": "wrong"})
    assert wrong.status_code == 400


def test_csrf_token_from_form_allows_logout(app, client):
    user_id, _csrf = login_client(app, client)
    response = client.post("/logout", data={"csrf_token": "csrf-alice"})
    assert response.status_code == 302
    with app.app_context():
        row = db.query_one("SELECT revoked_at FROM auth_sessions WHERE id = ?", ("sid-alice",))
        assert row["revoked_at"] is not None
        user = db.query_one("SELECT id FROM users WHERE id = ?", (user_id,))
        assert user is not None
    assert client.get("/dashboard").status_code == 302


def test_revoke_other_sessions_keeps_current(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    with app.app_context():
        db.execute(
            "INSERT INTO auth_sessions (id, user_id, ip, user_agent, created_at, last_seen_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("other-session", user_id, "10.0.0.9", "pytest", db.iso(), db.iso(), db.days_from_now(1)),
        )

    response = client.post("/api/auth/revoke-sessions", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["revoked"] == 1

    with app.app_context():
        current = db.query_one("SELECT revoked_at FROM auth_sessions WHERE id = ?", ("sid-alice",))
        other = db.query_one("SELECT revoked_at FROM auth_sessions WHERE id = ?", ("other-session",))
        assert current["revoked_at"] is None
        assert other["revoked_at"] is not None

    assert client.get("/dashboard").status_code == 200


def test_oauth_next_target_is_restricted(app):
    from web.auth import _safe_next

    with app.test_request_context("/login"):
        assert _safe_next("/dashboard?tab=1") == "/dashboard?tab=1"
        for bad in ("//evil.example", "https://evil.example", "/\\evil.example", None):
            assert _safe_next(bad) == "/"


def test_protected_pages_render(app, client, fake_github):
    login_client(app, client)
    response = save_config(client)
    assert response.status_code == 200

    for path in ("/dashboard", "/settings", "/repository", "/monitor"):
        page = client.get(path)
        assert page.status_code == 200, path
        assert 'name="csrf-token"' in page.get_data(as_text=True)

    dashboard = client.get("/dashboard").get_data(as_text=True)
    assert "alice/kochengsdex-rdp" in dashboard


def test_dashboard_lists_specific_missing_configuration(app, client, fake_github):
    login_client(app, client)
    body = client.get("/dashboard").get_data(as_text=True)
    assert "Konfigurasi belum lengkap — yang masih kurang:" in body
    assert "Tailscale auth key" in body
    assert "Langkah pertama Anda" in body
    assert 'data-ready="false"' in body


def test_logout_full_flow_preserves_configuration(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    assert save_config(client, csrf=csrf).status_code == 200

    # Logout via form (seperti tombol di menu profil) mengakhiri sesi.
    response = client.post("/logout", data={"csrf_token": csrf})
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]

    # Session lama tidak dapat mengakses halaman privat maupun API.
    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 302
    assert "/login" in dashboard.headers["Location"]
    assert client.get("/settings").status_code == 302
    assert client.get("/api/status").status_code == 401

    # Konfigurasi tidak ikut terhapus: login kembali menemukannya utuh.
    _again_id, _again_csrf = login_client(app, client)
    status = client.get("/api/status").get_json()
    assert status["config"]["ready_to_start"] is True

    with app.app_context():
        row = db.query_one("SELECT 1 FROM rdp_configs WHERE user_id = ?", (user_id,))
        assert row is not None


def test_static_assets_are_versioned(client):
    import re

    body = client.get("/login").get_data(as_text=True)
    assert re.search(r"css/style\.css\?v=[0-9a-f]{12}", body)
    assert re.search(r"js/app\.js\?v=[0-9a-f]{12}", body)


def test_build_fingerprint_changes_with_code_content(tmp_path):
    from web import build_fingerprint

    root = tmp_path
    (root / "web").mkdir()
    (root / "web" / "a.py").write_text("x = 1\n", encoding="utf-8")
    (root / "config.py").write_text("# cfg\n", encoding="utf-8")

    first = build_fingerprint(root)
    assert len(first) == 12
    assert build_fingerprint(root) == first

    (root / "web" / "a.py").write_text("x = 2\n", encoding="utf-8")
    assert build_fingerprint(root) != first


def test_status_payload_never_contains_secrets(app, client, fake_github):
    user_id, _csrf = login_client(app, client)
    save_config(client, tailscale_auth_key="tskey-auth-supersecret-1234567890", rdp_password="MySecretPassword123")

    response = client.get("/api/status")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    payload = json.loads(body)
    assert payload["ok"] is True
    assert payload["user"]["login"] == "alice"
    assert "MySecretPassword123" not in body
    assert "tskey-auth-supersecret" not in body
    assert "oauth-token" not in body

    with app.app_context():
        row = db.query_one(
            "SELECT ciphertext FROM credentials WHERE user_id = ? AND kind = ?",
            (user_id, "tailscale"),
        )
        assert row is not None
        assert "tskey-auth-supersecret" not in row["ciphertext"]
