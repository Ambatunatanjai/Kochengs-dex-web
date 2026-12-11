"""Dual mode RDP: Tailscale (default) + Public VPS Gateway (FRP)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from conftest import login_client, make_user, save_config

from web import db, gateway

PASSWORD = "VeryStrongPassword1"
FULL_NAME = "alice/kochengsdex-rdp"
TEST_HOST = "203.0.113.10"


def configure_gateway(app, *, verify=False, port_min=20000, port_max=20099):
    app.config.update(
        GATEWAY_PUBLIC_HOST=TEST_HOST,
        GATEWAY_BIND_PORT=7000,
        GATEWAY_PORT_MIN=port_min,
        GATEWAY_PORT_MAX=port_max,
        FRP_TOKEN="shared-test-token",
        GATEWAY_VERIFY_ENABLED=verify,
        GATEWAY_PROBE_HOST="127.0.0.1",
        GATEWAY_PROBE_TIMEOUT_SECONDS=1,
    )


def start(client, csrf, **payload):
    response = client.post("/api/start", json=payload, headers={"X-CSRF-Token": csrf})
    assert response.status_code == 202, response.get_json()
    return response.get_json()["session"]


def save_gateway(client, csrf):
    response = save_config(
        client,
        csrf=csrf,
        rdp_password=PASSWORD,
        tailscale_auth_key="",
        connection_mode="gateway",
    )
    assert response.status_code == 200, response.get_json()
    return response.get_json()["config"]


def gateway_connection_payload(fake_github, *, port, tunnel_id, frpc_ready=True):
    fake_github.mark_ready(FULL_NAME)
    raw = json.loads(fake_github.files[FULL_NAME]["connection.json"].decode())
    raw.update(
        {
            "connection_mode": "gateway",
            "gateway_host": TEST_HOST,
            "gateway_port": port,
            "gateway_tunnel_id": tunnel_id,
            "frpc_ready": frpc_ready,
        }
    )
    fake_github.files[FULL_NAME]["connection.json"] = json.dumps(raw).encode()
    return raw


def test_default_mode_is_tailscale_and_key_required(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    rejected = save_config(client, csrf=csrf, rdp_password=PASSWORD, tailscale_auth_key="")
    assert rejected.status_code == 400

    saved = save_config(client, csrf=csrf, rdp_password=PASSWORD)
    assert saved.status_code == 200, saved.get_json()
    config = saved.get_json()["config"]
    assert config["preferred_connection_mode"] == "tailscale"
    assert config["connection_modes"][0]["value"] == "tailscale"
    assert config["connection_modes"][0]["badge"] == "Recommended"


def test_gateway_rejected_when_server_not_configured(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    rejected = save_config(client, csrf=csrf, rdp_password=PASSWORD, tailscale_auth_key="", connection_mode="gateway")
    assert rejected.status_code == 400

    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    started = client.post(
        "/api/start",
        json={"duration_minutes": 60, "connection_mode": "gateway"},
        headers={"X-CSRF-Token": csrf},
    )
    assert started.status_code == 400


def test_gateway_save_without_tailscale_key_and_preferences(app, client, fake_github):
    configure_gateway(app)
    _user_id, csrf = login_client(app, client)
    config = save_gateway(client, csrf)
    assert config["preferred_connection_mode"] == "gateway"
    assert config["ready_to_start"] is True
    assert config["missing"] == []
    assert config["gateway"]["configured"] is True
    assert config["gateway"]["public_host"] == TEST_HOST

    prefs = client.post(
        "/api/rdp/preferences",
        json={"connection_mode": "tailscale"},
        headers={"X-CSRF-Token": csrf},
    )
    assert prefs.status_code == 200, prefs.get_json()
    assert prefs.get_json()["preferences"]["connection_mode"] == "tailscale"


def test_gateway_start_allocates_port_and_secrets(app, client, fake_github):
    configure_gateway(app)
    user_id, csrf = login_client(app, client)
    save_gateway(client, csrf)
    # Simulasi repository yang sebelumnya dipakai sesi Tailscale: secret
    # lama harus dibersihkan sesi gateway, bukan diset kosong.
    fake_github.secrets[FULL_NAME] = {"TS_AUTHKEY": "tskey-auth-stale-lama"}

    session = start(client, csrf, duration_minutes=60, connection_mode="gateway")
    assert session["connection_mode"] == "gateway"
    assert session["connection_mode_label"] == "Public VPS Gateway"
    assert session["gateway_port"] == 20000
    assert session["gateway_tunnel_id"].startswith("ks_")
    assert session["gateway_status"] == "allocated"

    secrets = fake_github.secrets[FULL_NAME]
    assert secrets["CONNECTION_MODE"] == "gateway"
    assert secrets["FRP_SERVER_HOST"] == TEST_HOST
    assert secrets["FRP_SERVER_PORT"] == "7000"
    assert secrets["FRP_TOKEN"] == "shared-test-token"
    assert secrets["FRPC_REMOTE_PORT"] == "20000"
    assert secrets["FRPC_PROXY_NAME"] == session["gateway_tunnel_id"]
    assert len(secrets["GATEWAY_TUNNEL_TOKEN"]) >= 32
    # Sesi gateway tidak pernah menerima auth key Tailscale: secret lama
    # dihapus lewat DELETE (set_secret("") ditolak GitHubClient asli).
    assert "TS_AUTHKEY" not in secrets
    assert (FULL_NAME, "TS_AUTHKEY") in fake_github.deleted_secrets

    with app.app_context():
        tunnel = gateway.tunnel_for_session(session["id"])
        assert tunnel["gateway_port"] == 20000
        assert tunnel["status"] == "allocated"
        # Plaintext token sesi hanya hidup sampai provisioning selesai.
        assert tunnel["token_ciphertext"] is None
        assert tunnel["token_hash"] != secrets["GATEWAY_TUNNEL_TOKEN"]
        assert gateway.verify_token(secrets["GATEWAY_TUNNEL_TOKEN"], tunnel["token_hash"])


def test_tailscale_start_unchanged(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    session = start(client, csrf, duration_minutes=60)
    assert session["connection_mode"] == "tailscale"
    assert session["gateway_port"] is None
    secrets = fake_github.secrets[FULL_NAME]
    assert secrets["CONNECTION_MODE"] == "tailscale"
    assert secrets["TS_AUTHKEY"].startswith("tskey-auth-")


def test_gateway_ready_requires_matching_tunnel(app, client, fake_github):
    configure_gateway(app)
    _user_id, csrf = login_client(app, client)
    save_gateway(client, csrf)
    session = start(client, csrf, duration_minutes=60, connection_mode="gateway")

    # Port dari runner tidak cocok dengan alokasi panel: belum Ready.
    gateway_connection_payload(fake_github, port=20001, tunnel_id=session["gateway_tunnel_id"])
    status = client.get("/api/status").get_json()
    assert status["session"]["connection_ready"] is False
    assert status["session"]["gateway_status"] == "tunnel_starting"

    # Identitas cocok (verifikasi panel nonaktif di test ini): Ready dan
    # alamat tampil adalah IP publik + port alokasi panel.
    gateway_connection_payload(fake_github, port=20000, tunnel_id=session["gateway_tunnel_id"])
    status = client.get("/api/status").get_json()
    assert status["session"]["connection_ready"] is True
    assert status["session"]["gateway_status"] == "ready"
    assert status["session"]["ip"] == TEST_HOST
    assert status["session"]["port"] == 20000

    connection = client.get("/api/connection").get_json()
    assert connection["connection_mode"] == "gateway"
    assert connection["endpoint"] == f"{TEST_HOST}:20000"
    assert connection["gateway_port"] == 20000
    assert connection["frps_status"] == "active"


def test_gateway_probe_failure_blocks_ready(app, client, fake_github, monkeypatch):
    configure_gateway(app, verify=True)
    _user_id, csrf = login_client(app, client)
    save_gateway(client, csrf)
    session = start(client, csrf, duration_minutes=60, connection_mode="gateway")
    gateway_connection_payload(fake_github, port=20000, tunnel_id=session["gateway_tunnel_id"])

    monkeypatch.setattr("web.gateway.probe_gateway_port", lambda port: False)
    status = client.get("/api/status").get_json()
    assert status["session"]["connection_ready"] is False
    assert status["session"]["gateway_status"] == "verifying"

    monkeypatch.setattr("web.gateway.probe_gateway_port", lambda port: True)
    status = client.get("/api/status").get_json()
    assert status["session"]["connection_ready"] is True
    assert status["session"]["gateway_status"] == "ready"


def test_stop_releases_port_with_reuse_grace(app, client, fake_github):
    configure_gateway(app)
    user_id, csrf = login_client(app, client)
    save_gateway(client, csrf)
    session = start(client, csrf, duration_minutes=60, connection_mode="gateway")

    stopped = client.post("/api/stop", json={}, headers={"X-CSRF-Token": csrf})
    assert stopped.status_code == 200, stopped.get_json()
    assert stopped.get_json()["confirmed"] is True

    with app.app_context():
        tunnel = gateway.tunnel_for_session(session["id"])
        assert tunnel["status"] == "released"
        row = db.query_one("SELECT gateway_status FROM rdp_sessions WHERE id = ?", (session["id"],))
        assert row["gateway_status"] == "released"

    # Port yang baru dilepas tidak langsung dipakai ulang (grace period).
    second = start(client, csrf, duration_minutes=60, connection_mode="gateway")
    assert second["gateway_port"] != session["gateway_port"]


def test_restart_inherits_gateway_mode(app, client, fake_github):
    configure_gateway(app)
    _user_id, csrf = login_client(app, client)
    save_gateway(client, csrf)
    first = start(client, csrf, duration_minutes=60, connection_mode="gateway")

    restarted = client.post("/api/restart", json={}, headers={"X-CSRF-Token": csrf})
    assert restarted.status_code == 202, restarted.get_json()
    session = restarted.get_json()["session"]
    assert session["connection_mode"] == "gateway"
    assert session["id"] != first["id"]
    assert fake_github.secrets[FULL_NAME]["CONNECTION_MODE"] == "gateway"

    with app.app_context():
        assert gateway.tunnel_for_session(first["id"])["status"] == "released"


def test_start_uses_saved_gateway_preference_without_explicit_mode(app, client, fake_github):
    """Alur UI terpadu: metode dipilih sekali di Settings (tersimpan),
    lalu START dari halaman Kontrol mengirim body kosong — backend harus
    tetap memilih gateway tanpa pernah menuntut Tailscale Auth Key."""
    configure_gateway(app)
    _user_id, csrf = login_client(app, client)
    save_gateway(client, csrf)

    status = client.get("/api/status").get_json()
    assert status["config"]["preferred_connection_mode"] == "gateway"
    # Tanpa Tailscale Auth Key sama sekali, konfigurasi tetap siap START.
    assert status["config"]["ready_to_start"] is True
    assert all(item["key"] != "tailscale" for item in status["config"]["missing"])

    session = start(client, csrf, duration_minutes=60)
    assert session["connection_mode"] == "gateway"
    assert session["gateway_port"] == 20000
    secrets = fake_github.secrets[FULL_NAME]
    assert secrets["CONNECTION_MODE"] == "gateway"
    assert "TS_AUTHKEY" not in secrets
    assert (FULL_NAME, "TS_AUTHKEY") in fake_github.deleted_secrets
    assert secrets["FRPC_REMOTE_PORT"] == "20000"


def test_switching_back_to_tailscale_without_key_blocks_start_clearly(app, client, fake_github):
    configure_gateway(app)
    _user_id, csrf = login_client(app, client)
    save_gateway(client, csrf)

    prefs = client.post(
        "/api/rdp/preferences",
        json={"connection_mode": "tailscale"},
        headers={"X-CSRF-Token": csrf},
    )
    assert prefs.status_code == 200, prefs.get_json()

    started = client.post("/api/start", json={"duration_minutes": 60}, headers={"X-CSRF-Token": csrf})
    assert started.status_code == 400
    assert "Tailscale" in started.get_json()["error"]


def test_mode_selection_only_on_settings_page(app, client, fake_github):
    configure_gateway(app)
    _user_id, csrf = login_client(app, client)
    save_gateway(client, csrf)

    settings = client.get("/settings").get_data(as_text=True)
    assert settings.count('name="connection_mode"') == 2
    assert "mode-card" in settings
    assert 'id="connection-mode"' in settings

    rdp_page = client.get("/rdp").get_data(as_text=True)
    assert 'name="connection_mode"' not in rdp_page
    assert "data-pref-mode-badge" in rdp_page

    control = client.get("/control").get_data(as_text=True)
    assert 'name="connection_mode"' not in control
    assert "data-run-mode-input" not in control
    assert "data-run-mode-label" in control


def test_allocation_unique_and_exhaustion(app):
    configure_gateway(app, port_min=20000, port_max=20001)
    session_ids = []
    with app.app_context():
        for index in range(3):
            user_id = make_user(app, login=f"user{index}", github_id=100 + index, with_oauth=False)
            cursor = db.execute(
                "INSERT INTO rdp_sessions (user_id, status, created_at) VALUES (?, 'provisioning', ?)",
                (user_id, db.iso()),
            )
            session_ids.append((user_id, int(cursor.lastrowid)))

        first = gateway.allocate_tunnel(session_ids[0][0], session_ids[0][1], None)
        second = gateway.allocate_tunnel(session_ids[1][0], session_ids[1][1], None)
        assert first["gateway_port"] != second["gateway_port"]
        assert first["tunnel_id"] != second["tunnel_id"]
        with pytest.raises(gateway.GatewayError):
            gateway.allocate_tunnel(session_ids[2][0], session_ids[2][1], None)


def _load_plugin():
    plugin_dir = Path(__file__).resolve().parent.parent / "deploy" / "frp"
    sys.path.insert(0, str(plugin_dir))
    import tunnel_auth  # noqa: PLC0415

    return tunnel_auth


def test_frps_plugin_authorizes_only_the_allocated_tunnel(app):
    configure_gateway(app)
    plugin = _load_plugin()
    user_id = make_user(app, login="pluginuser", github_id=777, with_oauth=False)
    with app.app_context():
        cursor = db.execute(
            "INSERT INTO rdp_sessions (user_id, status, created_at, expires_at) VALUES (?, 'provisioning', ?, ?)",
            (user_id, db.iso(), None),
        )
        session_id = int(cursor.lastrowid)
        future = "2099-01-01T00:00:00+00:00"
        db.execute("UPDATE rdp_sessions SET expires_at = ? WHERE id = ?", (future, session_id))
        allocation = gateway.allocate_tunnel(user_id, session_id, future)
        db_path = str(app.config["DATABASE_PATH"])

    tunnel_id = allocation["tunnel_id"]
    token = allocation["token"]
    good = {
        "user": {"metas": {"tunnel_id": tunnel_id, "tunnel_token": token}},
        "proxy_name": tunnel_id,
        "proxy_type": "tcp",
        "remote_port": allocation["gateway_port"],
    }
    assert plugin.authorize_new_proxy(good, db_path) == (True, "")

    wrong_token = json.loads(json.dumps(good))
    wrong_token["user"]["metas"]["tunnel_token"] = "salah-total"
    assert plugin.authorize_new_proxy(wrong_token, db_path)[0] is False

    wrong_port = json.loads(json.dumps(good))
    wrong_port["remote_port"] = allocation["gateway_port"] + 1
    assert plugin.authorize_new_proxy(wrong_port, db_path)[0] is False

    wrong_name = json.loads(json.dumps(good))
    wrong_name["proxy_name"] = "ks_sesilain"
    assert plugin.authorize_new_proxy(wrong_name, db_path)[0] is False

    assert plugin.authorize_login({"metas": {"tunnel_id": tunnel_id, "tunnel_token": token}}, db_path) == (True, "")
    assert plugin.authorize_login({"metas": {"tunnel_id": tunnel_id, "tunnel_token": "x"}}, db_path)[0] is False

    with app.app_context():
        db.execute(
            "UPDATE gateway_tunnels SET expires_at = '2000-01-01T00:00:00+00:00' WHERE session_id = ?",
            (session_id,),
        )
    assert plugin.authorize_new_proxy(good, db_path)[0] is False
