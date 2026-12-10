"""Visibilitas & integrasi tombol Google di semua permukaan auth.

Regresi yang dituju: tombol Google dulu hanya dirender bila
GOOGLE_CLIENT_ID/SECRET terisi env, sehingga di deployment tanpa env
tersebut opsi Google hilang total dari login & landing.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_google_button_visible_on_login_even_when_not_configured(client):
    body = client.get("/login").get_data(as_text=True)
    assert "Continue with Google" in body
    assert 'href="/auth/google' in body
    assert "data-oauth-start" in body


def test_google_button_visible_on_register_page(client):
    response = client.get("/register")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "Buat akun Kochengsdex" in body
    assert "Continue with Google" in body
    assert "/auth/google" in body
    # Halaman login menautkan ke registrasi dan sebaliknya.
    assert "/register" in client.get("/login").get_data(as_text=True)
    assert "/login" in body


def test_google_button_visible_on_landing_and_public_header(client):
    body = client.get("/").get_data(as_text=True)
    # Hero + CTA penutup terhubung ke endpoint yang sama (header tidak
    # lagi menampilkan tombol auth sejak perapihan header).
    assert body.count("/auth/google") >= 2
    assert "Continue with Google" in body


def test_google_start_without_config_redirects_with_error_flash(client):
    response = client.get("/auth/google", follow_redirects=True)
    assert response.status_code == 200
    assert "belum dikonfigurasi" in response.get_data(as_text=True)


def test_google_start_when_configured_redirects_to_google(app, client):
    app.config.update(GOOGLE_CLIENT_ID="google-client-123", GOOGLE_CLIENT_SECRET="s3cret")
    response = client.get("/auth/google")
    assert response.status_code == 302
    assert "accounts.google.com" in response.headers["Location"]
    assert "state=" in response.headers["Location"]


def test_existing_github_login_still_works(app, client, fake_github):
    from conftest import login_client

    login_client(app, client)
    assert client.get("/dashboard").status_code == 200


def test_google_ui_static_contracts():
    app_js = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    css = (ROOT / "static" / "css" / "style.css").read_text(encoding="utf-8")
    assert "data-oauth-start" in app_js
    assert "Menghubungkan ke Google" in app_js
    assert ".btn-google:focus-visible" in css
    assert ".btn.is-loading" in css
