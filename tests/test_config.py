from __future__ import annotations

import os

import pytest
from conftest import login_client, save_config

from web import db, rdp
from web.crypto import decrypt_text
from web.tailscale import validate_auth_key


def test_repo_name_validation():
    assert rdp.validate_repo_name("kochengsdex-rdp") == "kochengsdex-rdp"
    assert rdp.validate_repo_name("A.b_c-1") == "A.b_c-1"
    for bad in ("", " ", "-leading", "trailing-", "with space", "repo.git", "..", "a" * 101):
        with pytest.raises(rdp.ConfigError):
            rdp.validate_repo_name(bad)


def test_rdp_username_validation():
    assert rdp.validate_rdp_username("Kocheng") == "Kocheng"
    for bad in ("", "admin", "Administrator", "has space", "a" * 21, "-user"):
        with pytest.raises(rdp.ConfigError):
            rdp.validate_rdp_username(bad)


def test_rdp_password_validation():
    assert rdp.validate_rdp_password("longenoughpass") == "longenoughpass"
    for bad in ("short", "a" * 65, "line\nbreak-password"):
        with pytest.raises(rdp.ConfigError):
            rdp.validate_rdp_password(bad)


def test_tailscale_key_format_without_network():
    valid = validate_auth_key("tskey-auth-" + "a" * 24, check_network=False)
    assert valid["valid"] is True

    for bad in ("", "tskey-api-abc", "not-a-key", "tskey-auth-"):
        result = validate_auth_key(bad, check_network=False)
        assert result["valid"] is False
        assert result["checks"][0]["ok"] is False


def test_save_configuration_encrypts_password(app, client, fake_github):
    user_id, _csrf = login_client(app, client)
    response = save_config(client, rdp_password="VeryStrongPassword1")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["config"]["configured"] is True
    assert payload["config"]["repo_full_name"] == "alice/kochengsdex-rdp"
    assert "VeryStrongPassword1" not in str(payload)

    with app.app_context():
        row = db.query_one("SELECT password_ciphertext FROM rdp_configs WHERE user_id = ?", (user_id,))
        assert row is not None
        assert row["password_ciphertext"] != "VeryStrongPassword1"
        assert decrypt_text(row["password_ciphertext"]) == "VeryStrongPassword1"
        credential = db.query_one(
            "SELECT ciphertext FROM credentials WHERE user_id = ? AND kind = 'tailscale'",
            (user_id,),
        )
        assert credential is not None
        assert "tskey-auth" not in credential["ciphertext"]


def test_save_configuration_rejects_invalid_fields(app, client, fake_github):
    login_client(app, client)

    assert save_config(client, repo_name="has space").status_code == 400
    assert save_config(client, rdp_username="admin").status_code == 400
    assert save_config(client, session_minutes="1").status_code == 400
    assert save_config(client, session_minutes="999").status_code == 400
    assert save_config(client, session_minutes="abc").status_code == 400
    assert save_config(client, repo_visibility="internal").status_code == 400


def test_save_configuration_requires_owner_token(app, client, fake_github):
    login_client(app, client)
    fake_github.login = "mallory"

    response = save_config(client, github_token="ghp_abcdefghijklmnopqrstuvwxyz0123456789")
    assert response.status_code == 400
    assert "akun lain" in response.get_json()["error"]

    with app.app_context():
        row = db.query_one("SELECT 1 FROM credentials WHERE kind = 'github_pat'")
        assert row is None


def test_generated_password_is_not_exposed(app, client, fake_github):
    user_id, _csrf = login_client(app, client)
    response = save_config(client, generate_password="1")
    assert response.status_code == 200
    assert "password_ciphertext" not in str(response.get_json())

    with app.app_context():
        row = db.query_one(
            "SELECT password_ciphertext, password_generated FROM rdp_configs WHERE user_id = ?", (user_id,)
        )
        assert row["password_generated"] == 1
        assert len(decrypt_text(row["password_ciphertext"])) == 20


def test_status_limits_are_clamped(app, client, fake_github):
    login_client(app, client)
    save_config(client)

    for path in ("/api/sessions?limit=abc", "/api/sessions?limit=-5", "/api/activity?limit=abc"):
        response = client.get(path)
        assert response.status_code == 200, path
        assert response.get_json()["ok"] is True


def test_missing_configuration_is_specific(app, client, fake_github):
    user_id, _csrf = login_client(app, client)

    with app.app_context():
        before = rdp.public_config(user_id)
        assert before["configured"] is False
        assert before["ready_to_start"] is False
        keys = {item["key"] for item in before["missing"]}
        # Setelah login OAuth hanya tersisa Tailscale + config yang belum disimpan.
        assert keys == {"tailscale", "repo_name", "rdp_username"}

    assert save_config(client).status_code == 200

    with app.app_context():
        after = rdp.public_config(user_id)
        assert after["configured"] is True
        assert after["ready_to_start"] is True
        assert after["missing"] == []

    status = client.get("/api/status").get_json()
    assert status["config"]["ready_to_start"] is True


def test_start_reports_specific_missing_items(app, client, fake_github):
    user_id, csrf = login_client(app, client)

    with app.app_context():
        db.execute(
            "INSERT INTO rdp_configs (user_id, repo_owner, repo_name, repo_visibility, rdp_username, "
            "password_ciphertext, password_generated, session_minutes, setup_state, created_at, updated_at) "
            "VALUES (?, 'alice', 'kochengsdex-rdp', 'private', 'Kocheng', 'cipher', 0, 60, 'pending', ?, ?)",
            (user_id, db.iso(), db.iso()),
        )

    response = client.post("/api/start", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 400
    error = response.get_json()["error"]
    assert "Konfigurasi belum lengkap" in error
    assert "Tailscale auth key" in error


def test_save_succeeds_even_when_tailscale_network_unreachable(app, client, fake_github, monkeypatch):
    import requests

    def failing_get(*args, **kwargs):
        raise requests.ConnectionError("network unreachable")

    monkeypatch.setattr("web.tailscale.requests.get", failing_get)

    # Endpoint validasi tetap jujur: format valid, network_ok False.
    _user_id, csrf = login_client(app, client)
    validation = client.post(
        "/api/validate/tailscale",
        json={"tailscale_auth_key": "tskey-auth-test-key-1234567890"},
        headers={"X-CSRF-Token": csrf},
    )
    assert validation.status_code == 200
    payload = validation.get_json()
    assert payload["valid"] is True
    assert payload["network_ok"] is False

    # Penyimpanan tidak boleh gagal hanya karena jaringan server.
    assert save_config(client).status_code == 200
    status = client.get("/api/status").get_json()
    assert status["config"]["ready_to_start"] is True


def test_failed_save_does_not_partially_persist_credentials(app, client, fake_github, monkeypatch):
    user_id, _csrf = login_client(app, client)
    fake_github.login = "alice"
    # Fixture fake_github men-stub validator Tailscale; kembalikan yang asli
    # supaya format kunci API benar-benar ditolak pada tes ini.
    monkeypatch.setattr("web.rdp.validate_auth_key", validate_auth_key)

    response = save_config(
        client,
        github_token="ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        tailscale_auth_key="tskey-api-not-an-auth-key",
    )
    assert response.status_code == 400

    with app.app_context():
        pat = db.query_one("SELECT 1 FROM credentials WHERE user_id = ? AND kind = 'github_pat'", (user_id,))
        assert pat is None
        assert db.query_one("SELECT 1 FROM rdp_configs WHERE user_id = ?", (user_id,)) is None


def test_save_and_readback_with_real_tailscale_validator(app, client, fake_github, monkeypatch):
    """Alur lengkap tanpa stub validator: simpan -> tersimpan permanen ->
    terbaca kembali (dekripsi) -> dikenali lengkap -> START berhasil."""
    from web.crypto import decrypt_text as decrypt

    monkeypatch.setattr("web.rdp.validate_auth_key", validate_auth_key)
    user_id, csrf = login_client(app, client)
    key = "tskey-auth-kExAmPLe1234567890AbCdEf"

    response = save_config(client, tailscale_auth_key=key)
    assert response.status_code == 200, response.get_json()

    with app.app_context():
        row = db.query_one("SELECT ciphertext FROM credentials WHERE user_id = ? AND kind = 'tailscale'", (user_id,))
        assert row is not None
        assert decrypt(row["ciphertext"]) == key
        config = rdp.public_config(user_id)
        assert config["ready_to_start"] is True
        assert config["missing"] == []
        token, _source = rdp.resolve_github_token(user_id)
        assert token == "oauth-token"

    # Halaman settings me-render nilai tersimpan (bukti terbaca dari DB).
    settings_body = client.get("/settings").get_data(as_text=True)
    assert 'value="kochengsdex-rdp"' in settings_body
    assert 'value="60"' in settings_body
    assert "Siap START" in settings_body

    # START memakai konfigurasi yang sama persis dari DB.
    started = client.post("/api/start", headers={"X-CSRF-Token": csrf})
    assert started.status_code == 202, started.get_json()
    assert fake_github.secrets["alice/kochengsdex-rdp"]["TS_AUTHKEY"] == key


def test_undecryptable_credentials_are_reported_specifically(app, client, fake_github):
    from cryptography.fernet import Fernet

    user_id, csrf = login_client(app, client)
    assert save_config(client).status_code == 200

    foreign = Fernet(Fernet.generate_key())
    with app.app_context():
        db.execute(
            "UPDATE credentials SET ciphertext = ? WHERE user_id = ? AND kind = 'tailscale'",
            (foreign.encrypt(b"tskey-auth-foreign").decode(), user_id),
        )
        db.execute(
            "UPDATE rdp_configs SET password_ciphertext = ? WHERE user_id = ?",
            (foreign.encrypt(b"foreign-password").decode(), user_id),
        )
        config = rdp.public_config(user_id)
        assert config["ready_to_start"] is False
        labels = " | ".join(item["label"] for item in config["missing"])
        assert "tidak dapat dibuka" in labels

    response = client.post("/api/start", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 400
    assert "tidak dapat dibuka" in response.get_json()["error"]


def test_config_persists_across_app_restart(app, client, fake_github, monkeypatch):
    """Test A: simpan -> aplikasi dibuat ulang (restart) dengan file DB yang
    sama -> konfigurasi tetap utuh dan terbaca."""
    from config import Config
    from web import create_app

    monkeypatch.setattr("web.rdp.validate_auth_key", validate_auth_key)
    user_id, _csrf = login_client(app, client)
    key = "tskey-auth-kPersist1234567890Ab"
    assert save_config(client, tailscale_auth_key=key).status_code == 200

    overrides = {
        "TESTING": True,
        "SECRET_KEY": app.config["SECRET_KEY"],
        "ENCRYPTION_KEY": app.config["ENCRYPTION_KEY"],
        "DATABASE_PATH": app.config["DATABASE_PATH"],
        "PROVISION_ASYNC": False,
        "RATELIMIT_ENABLED": False,
        "GITHUB_CLIENT_ID": "test-client",
        "GITHUB_CLIENT_SECRET": "test-secret",
        "SESSION_COOKIE_SECURE": False,
    }
    app2 = create_app(Config, overrides)
    client2 = app2.test_client()
    login_client(app2, client2)

    status = client2.get("/api/status").get_json()
    assert status["config"]["ready_to_start"] is True
    assert status["config"]["repo_full_name"] == "alice/kochengsdex-rdp"

    with app2.app_context():
        row = db.query_one("SELECT ciphertext FROM credentials WHERE user_id = ? AND kind = 'tailscale'", (user_id,))
        assert decrypt_text(row["ciphertext"]) == key

    body = client2.get("/settings").get_data(as_text=True)
    assert 'value="kochengsdex-rdp"' in body
    assert "Siap START" in body


def test_database_path_resolution_anchors_relative_paths():
    from config import _database_path

    relative = _database_path("./database/kochengsdex.sqlite3")
    assert os.path.isabs(relative)
    assert relative.endswith(os.path.join("database", "kochengsdex.sqlite3"))
    absolute = _database_path("/data/kochengsdex.sqlite3" if os.name != "nt" else r"C:\data\kochengsdex.sqlite3")
    assert os.path.isabs(absolute)


def test_tailscale_test_uses_stored_key(app, client, fake_github, monkeypatch):

    class FakeResponse:
        status_code = 200

    monkeypatch.setattr("web.tailscale.requests.get", lambda *args, **kwargs: FakeResponse())
    _user_id, csrf = login_client(app, client)
    assert save_config(client).status_code == 200

    response = client.post("/api/validate/tailscale", json={}, headers={"X-CSRF-Token": csrf})
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["source"] == "stored"
    assert payload["valid"] is True
    assert payload["network_ok"] is True


def test_github_test_uses_stored_token_and_distinguishes_owner(app, client, fake_github):
    """Test C: Uji GitHub memakai token tersimpan; token milik akun lain
    dibedakan dengan jelas dari token valid."""
    _user_id, csrf = login_client(app, client)

    stored = client.post("/api/validate/github", json={}, headers={"X-CSRF-Token": csrf})
    assert stored.status_code == 200
    stored_payload = stored.get_json()
    assert stored_payload["valid"] is True
    assert stored_payload["source"] in {"oauth", "pat"}

    fake_github.login = "mallory"
    other = client.post(
        "/api/validate/github",
        json={"github_token": "ghp_whatever"},
        headers={"X-CSRF-Token": csrf},
    )
    assert other.status_code == 200
    other_payload = other.get_json()
    assert other_payload["valid"] is False
    owner_check = next(check for check in other_payload["checks"] if check["name"] == "owner")
    assert owner_check["ok"] is False


def test_updating_other_fields_preserves_tailscale_key(app, client, fake_github, monkeypatch):
    """Test D: memperbarui field lain tanpa mengisi ulang Tailscale key
    tidak menghapus/mengubah key yang sudah tersimpan."""
    monkeypatch.setattr("web.rdp.validate_auth_key", validate_auth_key)
    user_id, _csrf = login_client(app, client)
    original_key = "tskey-auth-kOriginal1234567890"

    assert save_config(client, tailscale_auth_key=original_key).status_code == 200
    again = save_config(client, tailscale_auth_key="", session_minutes="120")
    assert again.status_code == 200, again.get_json()

    with app.app_context():
        row = db.query_one("SELECT ciphertext FROM credentials WHERE user_id = ? AND kind = 'tailscale'", (user_id,))
        assert decrypt_text(row["ciphertext"]) == original_key
        config = rdp.public_config(user_id)
        assert config["session_minutes"] == 120
        assert config["ready_to_start"] is True


def test_native_test_connection_forms_work_without_javascript(app, client, fake_github, monkeypatch):
    """Uji GitHub/Tailscale jalur form native: hasil validasi nyata dari
    backend ditampilkan lewat flash setelah redirect."""

    class FakeResponse:
        status_code = 200

    monkeypatch.setattr("web.tailscale.requests.get", lambda *args, **kwargs: FakeResponse())
    _user_id, csrf = login_client(app, client)
    assert save_config(client, csrf=csrf).status_code == 200

    github = client.post(
        "/settings/test-github",
        data={"csrf_token": csrf, "github_token": ""},
        follow_redirects=True,
    )
    assert github.status_code == 200
    assert "Koneksi GitHub valid" in github.get_data(as_text=True)

    tailscale = client.post(
        "/settings/test-tailscale",
        data={"csrf_token": csrf, "tailscale_auth_key": ""},
        follow_redirects=True,
    )
    assert tailscale.status_code == 200
    assert "lolos validasi" in tailscale.get_data(as_text=True)


def test_settings_native_form_post_persists_without_javascript(app, client, fake_github, monkeypatch):
    """Penyimpanan harus tetap terjadi lewat POST form native (jalur bila
    JavaScript tidak berjalan di browser), memakai validasi & enkripsi
    backend yang sama, lalu kembali ke Settings dengan pesan sukses."""
    monkeypatch.setattr("web.rdp.validate_auth_key", validate_auth_key)
    user_id, csrf = login_client(app, client)
    key = "tskey-auth-kNativeForm1234567890"

    response = client.post(
        "/settings",
        data={
            "csrf_token": csrf,
            "repo_name": "kochengsdex-rdp",
            "repo_visibility": "private",
            "rdp_username": "Kocheng",
            "session_minutes": "90",
            "tailscale_auth_key": key,
            "generate_password": "1",
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "Konfigurasi berhasil disimpan." in body
    assert 'value="90"' in body

    with app.app_context():
        row = db.query_one("SELECT ciphertext FROM credentials WHERE user_id = ? AND kind = 'tailscale'", (user_id,))
        assert row is not None
        assert decrypt_text(row["ciphertext"]) == key
        assert rdp.public_config(user_id)["ready_to_start"] is True


def test_settings_native_form_post_shows_real_validation_error(app, client, fake_github):
    user_id, csrf = login_client(app, client)

    response = client.post(
        "/settings",
        data={
            "csrf_token": csrf,
            "repo_name": "bad name",
            "repo_visibility": "private",
            "rdp_username": "Kocheng",
            "session_minutes": "60",
            "tailscale_auth_key": "tskey-auth-test-key-1234567890",
            "generate_password": "1",
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "Nama repository" in body

    with app.app_context():
        assert db.query_one("SELECT 1 FROM rdp_configs WHERE user_id = ?", (user_id,)) is None
