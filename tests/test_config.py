from __future__ import annotations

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
