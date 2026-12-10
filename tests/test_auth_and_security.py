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
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}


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


def test_root_redirects_anonymous_to_login(client):
    response = client.get("/")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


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
