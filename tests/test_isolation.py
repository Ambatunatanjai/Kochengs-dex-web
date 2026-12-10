from __future__ import annotations

from conftest import login_client, save_config

from web import db
from web.crypto import encrypt_text


def _insert_ready_session(app, user_id: int, password: str = "OwnerOnlyPassword123") -> int:
    with app.app_context():
        cursor = db.execute(
            "INSERT INTO rdp_sessions (user_id, run_id, repo_full_name, status, phase, progress_note, "
            "connection_ready, ip, hostname, port, rdp_username, password_ciphertext, started_at, "
            "expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                user_id,
                None,
                "alice/kochengsdex-rdp",
                "in_progress",
                "ready",
                "RDP aktif",
                1,
                "100.88.77.66",
                "kochengsdex-alice",
                3389,
                "Kocheng",
                encrypt_text(password),
                db.iso(),
                db.days_from_now(1),
                db.iso(),
            ),
        )
        return int(cursor.lastrowid)


def test_users_only_see_their_own_config_and_session(app, fake_github):
    alice_client = app.test_client()
    bob_client = app.test_client()

    alice_id, alice_csrf = login_client(app, alice_client, login="alice", github_id=1)
    bob_id, bob_csrf = login_client(app, bob_client, login="bob", github_id=2)

    assert save_config(alice_client, csrf=alice_csrf, repo_name="alice-rdp").status_code == 200
    assert save_config(bob_client, csrf=bob_csrf, repo_name="bob-rdp").status_code == 200

    _insert_ready_session(app, alice_id)

    alice_status = alice_client.get("/api/status").get_json()
    bob_status = bob_client.get("/api/status").get_json()

    assert alice_status["config"]["repo_full_name"] == "alice/alice-rdp"
    assert bob_status["config"]["repo_full_name"] == "bob/bob-rdp"
    assert alice_status["session"]["connection_ready"] is True
    assert bob_status["session"] is None

    alice_connection = alice_client.get("/api/connection?reveal=1").get_json()
    bob_connection = bob_client.get("/api/connection?reveal=1").get_json()
    assert alice_connection["password"] == "OwnerOnlyPassword123"
    assert bob_connection["available"] is False
    assert bob_connection.get("password") is None

    assert alice_id != bob_id


def test_cross_user_config_update_does_not_touch_other_rows(app, fake_github):
    alice_client = app.test_client()
    bob_client = app.test_client()
    alice_id, alice_csrf = login_client(app, alice_client, login="alice", github_id=1)
    bob_id, bob_csrf = login_client(app, bob_client, login="bob", github_id=2)

    save_config(alice_client, csrf=alice_csrf, repo_name="alice-rdp", rdp_username="AliceUser")
    save_config(bob_client, csrf=bob_csrf, repo_name="bob-rdp", rdp_username="BobUser")

    with app.app_context():
        alice_row = db.query_one("SELECT repo_name, rdp_username FROM rdp_configs WHERE user_id = ?", (alice_id,))
        bob_row = db.query_one("SELECT repo_name, rdp_username FROM rdp_configs WHERE user_id = ?", (bob_id,))
        assert (alice_row["repo_name"], alice_row["rdp_username"]) == ("alice-rdp", "AliceUser")
        assert (bob_row["repo_name"], bob_row["rdp_username"]) == ("bob-rdp", "BobUser")


def test_password_is_hidden_when_session_expired(app, client, fake_github):
    user_id, _csrf = login_client(app, client)
    save_config(client)

    with app.app_context():
        db.execute(
            "INSERT INTO rdp_sessions (user_id, status, phase, connection_ready, ip, hostname, port, "
            "rdp_username, password_ciphertext, started_at, expires_at, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                user_id,
                "in_progress",
                "ready",
                1,
                "100.1.1.1",
                "expired-host",
                3389,
                "Kocheng",
                encrypt_text("ExpiredPassword123"),
                db.iso(),
                db.iso(),
                db.iso(),
            ),
        )

    payload = client.get("/api/connection?reveal=1").get_json()
    assert payload["available"] is True
    assert payload["active"] is False
    assert payload["password"] is None
