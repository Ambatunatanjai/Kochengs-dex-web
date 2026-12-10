"""Permukaan auth landing/login: hanya dua tombol auth yang standar.

Kontrak tugas ini:
- hero hanya Google + GitHub (tanpa Pelajari Fitur), keduanya .btn-auth;
- header publik tidak menampilkan tombol login Google/GitHub;
- bottom CTA memakai .btn-auth yang sama;
- /login minimalis: hanya card utama (tanpa visual/aside/legal panjang).
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_hero_has_only_google_and_github_auth_buttons(client):
    body = client.get("/").get_data(as_text=True)
    assert "Pelajari Fitur" not in body
    # Dua tombol auth di hero + dua di bottom CTA, semuanya .btn-auth.
    assert body.count("btn btn-auth") == 4
    assert body.count("Continue with Google") == 2
    assert body.count("Continue with GitHub") == 2
    assert "btn-primary" not in body.split("hero-ctas")[1].split("</div>")[0]


def test_header_has_no_auth_buttons(client):
    body = client.get("/").get_data(as_text=True)
    header = body.split("</header>")[0]
    assert "/auth/google" not in header
    assert "/auth/github" not in header
    assert "public-header-actions" not in header
    # Navigasi publik tetap lengkap.
    assert "#tentang" in header and "#fitur" in header and "#cara-kerja" in header


def test_login_page_is_minimal_single_card(client):
    body = client.get("/login").get_data(as_text=True)
    assert "auth-layout-single" in body
    assert body.count("btn btn-auth btn-block") == 2
    assert "Continue with Google" in body
    assert "Continue with GitHub" in body
    # Elemen tambahan yang dihapus dari halaman login:
    assert "auth-visual" not in body
    assert "auth-aside" not in body
    assert "auth-legal" not in body
    assert "Keamanan bawaan" not in body
    assert "terminal-card" not in body


def test_register_page_uses_same_auth_card(client):
    body = client.get("/register").get_data(as_text=True)
    assert "Buat akun Kochengsdex" in body
    assert body.count("btn btn-auth btn-block") == 2


def test_shared_auth_button_css_contract():
    css = (ROOT / "static" / "css" / "style.css").read_text(encoding="utf-8")
    block = css.split(".btn-auth {", 1)[1].split("}", 1)[0]
    assert "min-height: 48px" in block
    assert "border-radius: 12px" in block
    assert ".btn-auth:focus-visible" in css
    assert ".btn-auth:hover" in css
    assert ".hero-ctas .btn-auth" in css
    # Aturan header-auth lama sudah tidak ada.
    assert ".public-header-actions" not in css
