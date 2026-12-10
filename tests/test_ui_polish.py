"""Polish UI: tema tombol Google, spacing tombol/card, avatar GitHub/Google."""

from __future__ import annotations

from pathlib import Path

from conftest import login_client

ROOT = Path(__file__).resolve().parent.parent


def test_csp_allows_google_avatar_host(client):
    response = client.get("/login")
    csp = response.headers.get("Content-Security-Policy", "")
    assert "https://avatars.githubusercontent.com" in csp
    assert "https://lh3.googleusercontent.com" in csp


def test_avatar_img_has_fallback_initial_and_settings_fallback(app, client, fake_github):
    user_id, _csrf = login_client(app, client)
    with app.app_context():
        from web import db

        db.execute(
            "UPDATE users SET avatar_url = 'https://avatars.githubusercontent.com/u/1?v=4' WHERE id = ?",
            (user_id,),
        )
    body = client.get("/dashboard").get_data(as_text=True)
    assert 'data-initial="A"' in body
    assert "<img class=\"avatar\"" in body

    settings_body = client.get("/settings").get_data(as_text=True)
    assert 'data-initial="A"' in settings_body


def test_settings_avatar_fallback_when_url_empty(app, client, fake_github):
    login_client(app, client)
    with app.app_context():
        from web import db

        # make_user fixtures memakai avatar_url kosong.
        db.execute("UPDATE users SET avatar_url = ''")
    body = client.get("/settings").get_data(as_text=True)
    assert "avatar-fallback" in body


def test_safe_avatar_url_accepts_only_https():
    from web.auth import _safe_avatar_url

    assert _safe_avatar_url("https://avatars.githubusercontent.com/u/1?v=4") is not None
    assert _safe_avatar_url("http://example.com/a.png") is None
    assert _safe_avatar_url("") is None
    assert _safe_avatar_url(None) is None


def test_google_pat_link_fills_empty_avatar(app, client, monkeypatch):
    from web import google_auth
    from web.auth import GitHubClient as _unused  # noqa: F401 (patch target exists)

    app.config.update(
        GOOGLE_CLIENT_ID="google-client-123",
        GOOGLE_CLIENT_SECRET="google-secret-test",
        GITHUB_CLIENT_ID="gh-client",
        GITHUB_CLIENT_SECRET="gh-secret",
    )
    claims = {
        "sub": "555000111222",
        "email": "pola@gmail.com",
        "name": "Pola",
        "email_verified": True,
        "picture": "",
    }
    monkeypatch.setattr(google_auth, "_exchange_code_for_token", lambda code: {"id_token": "x"})
    monkeypatch.setattr(google_auth, "_verify_id_token", lambda token, nonce: claims)

    class FakePAT:
        def __init__(self, token, api_url=None):
            pass

        def check_token(self):
            return {
                "id": 3131,
                "login": "polaGH",
                "scopes": "repo, workflow",
                "avatar_url": "https://avatars.githubusercontent.com/u/3131?v=4",
                "token_expires_at": "",
            }

    monkeypatch.setattr("web.auth.GitHubClient", FakePAT)
    client.get("/auth/google")
    with client.session_transaction() as sess:
        state = sess[google_auth.STATE_SESSION_KEY]
    client.get(f"/auth/google/callback?state={state}&code=c")
    client.get("/connect-github")
    with client.session_transaction() as sess:
        csrf = sess["_csrf_token"]
    response = client.post(
        "/connect-github/pat",
        data={"github_token": "ghp_validtoken123456", "csrf_token": csrf},
    )
    assert response.status_code == 302
    with app.app_context():
        from web import db

        row = db.query_one("SELECT * FROM users WHERE google_sub = '555000111222'")
        assert row["avatar_url"] == "https://avatars.githubusercontent.com/u/3131?v=4"
        assert row["github_login"] == "polaGH"


def test_ui_polish_css_contracts():
    css = (ROOT / "static" / "css" / "style.css").read_text(encoding="utf-8")
    app_js = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")

    # Tombol Google bertema gelap aplikasi, bukan putih polos.
    google_block = css.split(".btn-google {", 1)[1].split("}", 1)[0]
    assert "var(--panel-solid)" in google_block
    assert "#ffffff" not in google_block.lower()
    assert ".btn-google:focus-visible" in css

    # Card anak langsung main.page tidak lagi menempel (gap 0 terukur).
    assert "main.page > .card { margin-bottom: 20px; }" in css

    # Icon-button salin identitas berjarak layak.
    assert ".connection-grid dd.with-action { display: flex; align-items: center; gap: 8px" in css

    # Fallback avatar di JS bersama.
    assert "initAvatarFallbacks" in app_js
    assert "replaceBrokenAvatar" in app_js
