"""Google OAuth, gerbang koneksi GitHub untuk user Google, dan admin.

Alur OAuth diuji dengan menukar fungsi pertukaran/verifikasi token pada
modul google_auth (pola yang sama dengan FakeGitHub pada suite lama),
ditambah satu uji verifikasi tanda tangan JWKS RS256 yang sesungguhnya
dengan kunci RSA yang digenerate di dalam test.
"""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path

import pytest
from conftest import login_client
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from web import db
from web.github import GitHubError

SUPER_EMAIL = "kentuki" "meme@gmail.com"
ROOT = Path(__file__).resolve().parent.parent


def _configure_google(app):
    app.config.update(
        GOOGLE_CLIENT_ID="google-client-123",
        GOOGLE_CLIENT_SECRET="google-secret-test",
        GITHUB_CLIENT_ID="gh-client",
        GITHUB_CLIENT_SECRET="gh-secret",
    )


def _claims(**overrides):
    claims = {
        "sub": "109876543210123456789",
        "email": "gita@gmail.com",
        "name": "Gita Google",
        "email_verified": True,
        "picture": "",
        "iss": "https://accounts.google.com",
        "aud": "google-client-123",
    }
    claims.update(overrides)
    return claims


def _google_login(client, monkeypatch, claims):
    from web import google_auth

    monkeypatch.setattr(google_auth, "_exchange_code_for_token", lambda code: {"id_token": "unsigned.fake.token"})
    monkeypatch.setattr(google_auth, "_verify_id_token", lambda token, nonce: claims)
    response = client.get("/auth/google")
    assert response.status_code == 302
    assert "accounts.google.com" in response.headers["Location"]
    with client.session_transaction() as sess:
        state = sess[google_auth.STATE_SESSION_KEY]
    return client.get(f"/auth/google/callback?state={state}&code=authcode")


def _make_named_user(app, client, login, github_id, email=None, role=None):
    user_id, csrf = login_client(app, client, login=login, github_id=github_id)
    with app.app_context():
        if email:
            db.execute("UPDATE users SET email = ? WHERE id = ?", (email, user_id))
        if role:
            db.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    return user_id, csrf


def _user_row(app, user_id):
    with app.app_context():
        return db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))


# ---------------------------------------------------------------------------
# Google OAuth
# ---------------------------------------------------------------------------
def test_google_new_user_created_and_gated_until_github_connected(app, client, monkeypatch):
    _configure_google(app)
    response = _google_login(client, monkeypatch, _claims())
    assert response.status_code == 302
    with app.app_context():
        row = db.query_one("SELECT * FROM users WHERE google_sub = ?", ("109876543210123456789",))
    assert row is not None
    assert row["auth_method"] == "google"
    assert row["email"] == "gita@gmail.com"
    assert row["github_id"] < 0  # sintetis, belum ada GitHub asli

    gated = client.get("/dashboard")
    assert gated.status_code == 302
    assert "/connect-github" in gated.headers["Location"]

    api = client.get("/api/status")
    assert api.status_code == 403
    assert api.get_json()["github_required"] is True

    assert client.get("/connect-github").status_code == 200
    # Logout tetap bisa dilakukan saat belum terhubung.
    with client.session_transaction() as sess:
        csrf = sess["_csrf_token"]
    assert client.post("/logout", headers={"X-CSRF-Token": csrf}).status_code == 302


def test_google_existing_github_account_by_email_is_reused(app, client, monkeypatch):
    _configure_google(app)
    github_user_id, _csrf = _make_named_user(app, client, "alice", 4242, email="gita@gmail.com")
    other = app.test_client()
    response = _google_login(other, monkeypatch, _claims())
    assert response.status_code == 302
    row = _user_row(app, github_user_id)
    assert row["google_sub"] == "109876543210123456789"
    assert row["github_id"] == 4242
    # Akun existing sudah punya kredensial OAuth GitHub: gerbang lolos.
    assert other.get("/dashboard").status_code == 200


def test_google_unverified_email_and_bad_state_are_rejected(app, client, monkeypatch):
    _configure_google(app)
    # email_verified=false harus ditolak oleh verifikasi (disimulasikan
    # dengan verifikasi yang melempar error yang sama seperti produksi).
    from web import google_auth

    def rejecting_verify(token, nonce):
        raise GitHubError("Email Google belum terverifikasi.")

    monkeypatch.setattr(google_auth, "_exchange_code_for_token", lambda code: {"id_token": "x"})
    monkeypatch.setattr(google_auth, "_verify_id_token", rejecting_verify)
    client.get("/auth/google")
    with client.session_transaction() as sess:
        state = sess[google_auth.STATE_SESSION_KEY]
    response = client.get(f"/auth/google/callback?state={state}&code=c")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]
    with app.app_context():
        assert db.query_one("SELECT * FROM users WHERE google_sub = ?", ("109876543210123456789",)) is None

    # State salah ditolak sebelum pertukaran token.
    response = client.get("/auth/google/callback?state=salah&code=c")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_google_id_token_rs256_verification(app, monkeypatch):
    """Verifikasi tanda tangan JWKS yang sesungguhnya (bukan mock)."""
    _configure_google(app)
    from web import google_auth

    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_numbers = private.public_key().public_numbers()

    def b64u(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    jwk = {
        "kid": "test-key-1",
        "n": b64u(public_numbers.n.to_bytes((public_numbers.n.bit_length() + 7) // 8, "big")),
        "e": b64u(public_numbers.e.to_bytes((public_numbers.e.bit_length() + 7) // 8, "big")),
    }
    monkeypatch.setattr(google_auth, "_fetch_jwks", lambda: {"test-key-1": jwk})

    header = {"alg": "RS256", "kid": "test-key-1", "typ": "JWT"}
    now = int(time.time())
    good_claims = _claims(exp=now + 600, nonce="nonce-1", iat=now)
    payload = dict(good_claims)
    signing_input = ".".join(
        [
            b64u(json.dumps(header).encode()),
            b64u(json.dumps(payload).encode()),
        ]
    )
    signature = private.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    token = signing_input + "." + b64u(signature)

    with app.app_context():
        verified = google_auth._verify_id_token(token, "nonce-1")
        assert verified["email"] == "gita@gmail.com"

        tampered = dict(payload, aud="client-lain")
        bad_input = ".".join(
            [b64u(json.dumps(header).encode()), b64u(json.dumps(tampered).encode())]
        )
        bad_sig = private.sign(bad_input.encode(), padding.PKCS1v15(), hashes.SHA256())
        with pytest.raises(GitHubError):
            google_auth._verify_id_token(bad_input + "." + b64u(bad_sig), "nonce-1")

        expired = dict(payload, exp=now - 10)
        exp_input = ".".join([b64u(json.dumps(header).encode()), b64u(json.dumps(expired).encode())])
        exp_sig = private.sign(exp_input.encode(), padding.PKCS1v15(), hashes.SHA256())
        with pytest.raises(GitHubError):
            google_auth._verify_id_token(exp_input + "." + b64u(exp_sig), "nonce-1")


# ---------------------------------------------------------------------------
# Koneksi GitHub: PAT + OAuth link
# ---------------------------------------------------------------------------
class _FakePATClient:
    def __init__(self, token, api_url=None):
        self.token = token

    def check_token(self):
        if self.token == "ghp_validtoken123456":
            return {"id": 8899, "login": "gitaGH", "scopes": "repo, workflow", "token_expires_at": ""}
        if self.token == "ghp_limited123456":
            return {"id": 8899, "login": "gitaGH", "scopes": "read:user", "token_expires_at": ""}
        raise GitHubError("Bad credentials", status=401)


def test_connect_github_pat_valid_invalid_and_insufficient(app, client, monkeypatch, fake_github):
    _configure_google(app)
    monkeypatch.setattr("web.auth.GitHubClient", _FakePATClient)
    _google_login(client, monkeypatch, _claims())
    client.get("/connect-github")  # render form menerbitkan token CSRF sesi
    with client.session_transaction() as sess:
        csrf = sess["_csrf_token"]

    # Token tidak valid: ditolak, tidak ada kredensial.
    bad = client.post(
        "/connect-github/pat",
        data={"github_token": "ghp_salah", "csrf_token": csrf},
        follow_redirects=True,
    )
    assert "tidak valid" in bad.get_data(as_text=True)
    with app.app_context():
        row = db.query_one("SELECT * FROM users WHERE google_sub = ?", ("109876543210123456789",))
        assert db.query_one("SELECT 1 FROM credentials WHERE user_id = ? AND kind = 'github_pat'", (row["id"],)) is None

    # Izin tidak cukup: ditolak.
    limited = client.post(
        "/connect-github/pat",
        data={"github_token": "ghp_limited123456", "csrf_token": csrf},
        follow_redirects=True,
    )
    assert "repo" in limited.get_data(as_text=True)
    assert "/connect-github" in limited.request.path

    # Token valid: tersimpan terenkripsi, gerbang terbuka.
    ok = client.post(
        "/connect-github/pat",
        data={"github_token": "ghp_validtoken123456", "csrf_token": csrf},
    )
    assert ok.status_code == 302
    assert "/dashboard" in ok.headers["Location"]
    with app.app_context():
        row = db.query_one("SELECT * FROM users WHERE google_sub = ?", ("109876543210123456789",))
        cred = db.query_one(
            "SELECT * FROM credentials WHERE user_id = ? AND kind = 'github_pat'", (row["id"],)
        )
        assert cred is not None
        assert "ghp_validtoken123456" not in cred["ciphertext"]
        assert row["github_id"] == 8899
        assert row["github_login"] == "gitaGH"
    assert client.get("/dashboard").status_code == 200


def test_connect_github_oauth_link_flow(app, client, monkeypatch, fake_github):
    _configure_google(app)
    from web import auth as auth_module

    _google_login(client, monkeypatch, _claims())
    with app.app_context():
        google_row = db.query_one("SELECT * FROM users WHERE google_sub = ?", ("109876543210123456789",))
        google_id = int(google_row["id"])

    monkeypatch.setattr(auth_module, "exchange_code_for_token", lambda code: "oauth-token")
    monkeypatch.setattr(
        auth_module,
        "fetch_github_user",
        lambda token: {"id": 777, "login": "gitaGH", "_email": "gita@github.example", "_scopes": "repo,workflow"},
    )
    start = client.get("/auth/github?link=1")
    assert start.status_code == 302
    with client.session_transaction() as sess:
        state = sess[auth_module.STATE_SESSION_KEY]
        assert sess[auth_module.PURPOSE_SESSION_KEY] == "link"
    callback = client.get(f"/auth/github/callback?state={state}&code=abc")
    assert callback.status_code == 302
    assert "/dashboard" in callback.headers["Location"]

    row = _user_row(app, google_id)
    assert row["github_id"] == 777
    assert row["github_login"] == "gitaGH"
    with app.app_context():
        cred = db.query_one("SELECT 1 FROM credentials WHERE user_id = ? AND kind = 'github_oauth'", (google_id,))
        assert cred is not None
    # Sesi tetap milik user Google yang sama dan gerbang terbuka.
    assert client.get("/dashboard").status_code == 200


def test_connect_github_oauth_link_conflict_with_other_account(app, client, monkeypatch):
    _configure_google(app)
    from web import auth as auth_module

    _make_named_user(app, app.test_client(), "pemilik", 777, email="lain@example.com")
    _google_login(client, monkeypatch, _claims())
    monkeypatch.setattr(auth_module, "exchange_code_for_token", lambda code: "oauth-token")
    monkeypatch.setattr(
        auth_module,
        "fetch_github_user",
        lambda token: {"id": 777, "login": "pemilik", "_email": None, "_scopes": "repo"},
    )
    client.get("/auth/github?link=1")
    with client.session_transaction() as sess:
        state = sess[auth_module.STATE_SESSION_KEY]
    response = client.get(f"/auth/github/callback?state={state}&code=abc", follow_redirects=True)
    assert "sudah terhubung" in response.get_data(as_text=True)


# ---------------------------------------------------------------------------
# Admin, role, ban
# ---------------------------------------------------------------------------
def _setup_admin_world(app):
    super_client = app.test_client()
    super_id, super_csrf = _make_named_user(
        app, super_client, "boss", 9001, email=SUPER_EMAIL
    )
    admin_client = app.test_client()
    admin_id, admin_csrf = _make_named_user(
        app, admin_client, "bobby", 9002, email="bobby@example.com", role="admin"
    )
    user_client = app.test_client()
    user_id, user_csrf = _make_named_user(
        app, user_client, "carol", 9003, email="carol@example.com"
    )
    return {
        "super": (super_client, super_id, super_csrf),
        "admin": (admin_client, admin_id, admin_csrf),
        "user": (user_client, user_id, user_csrf),
    }


def test_regular_user_cannot_access_admin(app, fake_github):
    world = _setup_admin_world(app)
    user_client, _uid, _csrf = world["user"]
    assert user_client.get("/admin").status_code == 403
    assert user_client.get("/admin/users").status_code == 403
    assert user_client.get("/admin/admins").status_code == 403
    assert user_client.get("/admin/audit").status_code == 403


def test_superadmin_promotes_and_removes_admin_admin_cannot(app, fake_github):
    world = _setup_admin_world(app)
    super_client, super_id, super_csrf = world["super"]
    admin_client, admin_id, admin_csrf = world["admin"]
    _user_client, user_id, _user_csrf = world["user"]

    # ADMIN tidak boleh menambah admin (endpoint khusus superadmin).
    response = admin_client.post(
        "/admin/admins/add",
        data={"email": "carol@example.com"},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert response.status_code == 403
    assert _user_row(app, user_id)["role"] == "user"

    # SUPERADMIN mempromosikan user menjadi admin, lalu mencabutnya.
    response = super_client.post(
        "/admin/admins/add",
        data={"email": "carol@example.com"},
        headers={"X-CSRF-Token": super_csrf},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert _user_row(app, user_id)["role"] == "admin"

    response = super_client.post(
        f"/admin/admins/{user_id}/remove",
        headers={"X-CSRF-Token": super_csrf},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert _user_row(app, user_id)["role"] == "user"

    # SUPERADMIN tidak dapat dihapus/diturunkan oleh siapa pun termasuk dirinya via endpoint.
    response = super_client.post(
        f"/admin/admins/{super_id}/remove",
        headers={"X-CSRF-Token": super_csrf},
        follow_redirects=True,
    )
    assert "SUPERADMIN tidak dapat" in response.get_data(as_text=True)
    assert _user_row(app, super_id)["role"] == "superadmin"
    assert admin_id != super_id


def test_admin_cannot_ban_or_demote_superadmin(app, fake_github):
    from web import admin as admin_module

    world = _setup_admin_world(app)
    _super_client, super_id, _super_csrf = world["super"]
    admin_client, admin_id, _admin_csrf = world["admin"]

    with app.app_context():
        actor = db.query_one("SELECT * FROM users WHERE id = ?", (admin_id,))
        with pytest.raises(admin_module.AdminError):
            admin_module.ban_user(actor, super_id, "uji coba")
        with pytest.raises(admin_module.AdminError):
            admin_module.remove_admin(actor, super_id)
        with pytest.raises(admin_module.AdminError):
            admin_module.promote_to_admin(actor, admin_id)

    # Overview admin dapat diakses admin, berisi statistik nyata.
    body = admin_client.get("/admin").get_data(as_text=True)
    assert "Total pengguna" in body
    assert "Pengguna baru 14 hari terakhir" in body


def test_ban_unban_revokes_sessions_and_writes_audit(app, fake_github):
    world = _setup_admin_world(app)
    admin_client, admin_id, admin_csrf = world["admin"]
    user_client, user_id, _user_csrf = world["user"]

    assert user_client.get("/dashboard").status_code == 200

    response = admin_client.post(
        f"/admin/users/{user_id}/ban",
        data={"reason": "Penyalahgunaan akun"},
        headers={"X-CSRF-Token": admin_csrf},
        follow_redirects=True,
    )
    assert response.status_code == 200
    row = _user_row(app, user_id)
    assert row["status"] == "banned"
    assert row["ban_reason"] == "Penyalahgunaan akun"
    assert row["banned_by"] == admin_id
    assert row["banned_at"]

    # Sesi lama target tidak lagi berlaku.
    assert user_client.get("/dashboard").status_code == 302
    assert user_client.get("/api/status").status_code == 401

    with app.app_context():
        audit = db.query_one(
            "SELECT * FROM admin_audit_logs WHERE action = 'user_banned' AND target_user_id = ?",
            (user_id,),
        )
        assert audit is not None
        assert audit["actor_id"] == admin_id
        assert audit["success"] == 1

    # Unban mengembalikan akses setelah login ulang.
    admin_client.post(
        f"/admin/users/{user_id}/unban",
        headers={"X-CSRF-Token": admin_csrf},
        follow_redirects=True,
    )
    assert _user_row(app, user_id)["status"] == "active"
    fresh = app.test_client()
    login_client(app, fresh, login="carol", github_id=9003)
    assert fresh.get("/dashboard").status_code == 200

    with app.app_context():
        history = db.query_all(
            "SELECT action FROM admin_audit_logs WHERE target_user_id = ? ORDER BY id", (user_id,)
        )
        actions = [r["action"] for r in history]
        assert "user_banned" in actions and "user_unbanned" in actions


def test_admin_user_search_and_filter(app, fake_github):
    world = _setup_admin_world(app)
    super_client, _sid, _scsrf = world["super"]
    body = super_client.get("/admin/users?q=bobby").get_data(as_text=True)
    assert "bobby@example.com" in body
    assert "carol@example.com" not in body
    body = super_client.get("/admin/users?role=superadmin").get_data(as_text=True)
    assert SUPER_EMAIL in body
    assert "carol@example.com" not in body


# ---------------------------------------------------------------------------
# Landing + migrasi upgrade
# ---------------------------------------------------------------------------
def test_landing_services_section_and_branding(client):
    body = client.get("/").get_data(as_text=True)
    assert "Lainnya dari Kocheng's" in body
    assert "Kocheng Hosting" in body
    assert "https://kocheng.biz.id" in body
    assert "1 GB RAM" in body and "5 GB Disk" in body and "120% CPU" in body
    assert "Remorender" in body
    assert "https://remorender.kocheng.biz.id" in body
    assert "Coba Kocheng Hosting" in body
    assert "Coba Remorender" in body
    assert "data-reveal" in body
    # Branding utama kini Kochengsdex; tagline perusahaan hanya di footer.
    hero = body.split("hero-desc")[0]
    assert "Sesi Windows RDP dari browser Anda" in hero


def test_migration_0002_upgrades_existing_database(tmp_path):
    from cryptography.fernet import Fernet

    from config import Config
    from web import create_app
    from web import db as db_module

    db_path = tmp_path / "old.sqlite3"
    initial_sql = (ROOT / "database" / "migrations" / "0001_initial.sql").read_text(encoding="utf-8")
    conn = db_module.connect(db_path)
    conn.execute(
        "CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)"
    )
    for statement in db_module._split_statements(initial_sql):
        conn.execute(statement)
    conn.execute(
        "INSERT INTO schema_migrations (version, applied_at) VALUES ('0001_initial', ?)",
        (db_module.iso(),),
    )
    conn.execute(
        "INSERT INTO users (github_id, login, name, email, created_at, last_login_at) "
        "VALUES (42, 'lama', 'Lama', 'lama@example.com', ?, ?)",
        (db_module.iso(), db_module.iso()),
    )
    conn.commit()
    conn.close()

    app = create_app(
        Config,
        {
            "TESTING": True,
            "SECRET_KEY": "x" * 64,
            "ENCRYPTION_KEY": Fernet.generate_key().decode(),
            "DATABASE_PATH": str(db_path),
            "PROVISION_ASYNC": False,
            "RATELIMIT_ENABLED": False,
            "GITHUB_CLIENT_ID": "test-client",
            "GITHUB_CLIENT_SECRET": "test-secret",
            "SESSION_COOKIE_SECURE": False,
            "AUTO_RUN_SCHEDULER_ENABLED": False,
        },
    )
    with app.app_context():
        row = db.query_one("SELECT * FROM users WHERE github_id = 42")
        assert row is not None
        assert row["auth_method"] == "github"
        assert row["role"] == "user"
        assert row["status"] == "active"
        assert row["google_sub"] is None
        versions = [r["version"] for r in db.query_all("SELECT version FROM schema_migrations ORDER BY version")]
        assert versions == [
            "0001_initial",
            "0002_google_admin",
            "0003_rdp_duration_autorun_persistent",
            "0004_rdp_preferences_metrics_storage",
            "0005_backup_auto",
            "0006_backup_interval_minutes",
            "0007_dual_mode_gateway",
            "0008_backup_auto_restore",
            "0009_bot_manager",
            "0010_bot_agent_instance",
            "0011_bot_dep_installs",
        ]
