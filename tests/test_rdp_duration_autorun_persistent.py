"""Durasi sesi per-run, auto-run 6 jam (backend), persistent RDP storage."""

from __future__ import annotations

import io
import zipfile
from datetime import datetime, timedelta, timezone

from conftest import login_client, make_persistent_zip, save_config

from web import db, rdp, rdp_scheduler, rdp_storage

PASSWORD = "VeryStrongPassword1"
FULL_NAME = "alice/kochengsdex-rdp"
BOB_FULL_NAME = "bob/kochengsdex-rdp"


def past_iso(minutes: int = 1) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat(timespec="seconds")


def parse(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def start_with(client, csrf, **payload):
    response = client.post("/api/start", json=payload, headers={"X-CSRF-Token": csrf})
    assert response.status_code == 202, response.get_json()
    return response.get_json()["session"]


def session_row(app, user_id, session_id=None):
    with app.app_context():
        if session_id:
            return db.query_one("SELECT * FROM rdp_sessions WHERE id = ?", (session_id,))
        return db.query_one("SELECT * FROM rdp_sessions WHERE user_id = ? ORDER BY id DESC LIMIT 1", (user_id,))


def force_expired(app, session_id):
    with app.app_context():
        db.execute(
            "UPDATE rdp_sessions SET expires_at = ? WHERE id = ?",
            (past_iso(), session_id),
        )


def test_start_selection_stores_duration_autorun_and_secrets(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)

    session = start_with(client, csrf, duration_minutes=360, auto_run_enabled=True, persistent_enabled=True)
    assert session["duration_minutes"] == 360
    assert session["duration_label"] == "6 jam"
    assert session["auto_run_enabled"] is True
    assert session["auto_run_state"] == "armed"
    assert session["auto_run_label"] == "Auto-run Enabled"
    assert session["persistent_enabled"] is True

    row = session_row(app, user_id, session["id"])
    assert row["duration_minutes"] == 360
    assert row["auto_run_enabled"] == 1
    assert row["persistent_enabled"] == 1
    assert row["persistent_storage_id"]
    window = parse(row["expires_at"]) - parse(row["started_at"])
    assert window == timedelta(minutes=360)

    secrets = fake_github.secrets[FULL_NAME]
    assert secrets["SESSION_MINUTES"] == "360"
    assert secrets["PERSISTENT_ENABLED"] == "1"


def test_invalid_duration_rejected_by_backend(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)

    for invalid in (15, 0, 9999, "bukan-angka"):
        response = client.post("/api/start", json={"duration_minutes": invalid}, headers={"X-CSRF-Token": csrf})
        assert response.status_code == 400, (invalid, response.get_json())
    assert fake_github.dispatched == []


def test_auto_run_forced_off_for_non_six_hour_duration(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)

    session = start_with(client, csrf, duration_minutes=60, auto_run_enabled=True)
    assert session["auto_run_enabled"] is False
    assert session["auto_run_state"] == "disabled"
    row = session_row(app, user_id, session["id"])
    assert row["auto_run_enabled"] == 0
    assert fake_github.secrets[FULL_NAME]["SESSION_MINUTES"] == "60"


def test_ready_baseline_uses_runner_ready_time(app, client, fake_github):
    """expires_at dihitung backend dari waktu ready runner + durasi terpilih,
    bukan dari expires_at mentah connection.json (45 menit pada fake)."""
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    session = start_with(client, csrf, duration_minutes=10)
    fake_github.mark_ready(FULL_NAME)

    status = client.get("/api/status").get_json()
    assert status["session"]["connection_ready"] is True
    row = session_row(app, user_id, session["id"])
    assert row["expiry_baselined"] == 1
    assert parse(row["expires_at"]) - parse(row["started_at"]) == timedelta(minutes=10)


def test_expiry_stops_session_without_autorun(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    session = start_with(client, csrf, duration_minutes=10, auto_run_enabled=True)
    fake_github.mark_ready(FULL_NAME)
    client.get("/api/status")
    force_expired(app, session["id"])

    with app.app_context():
        processed = rdp.expire_due_sessions()
    assert processed == [session["id"]]

    row = session_row(app, user_id, session["id"])
    assert row["status"] == "expired"
    assert row["auto_run_state"] == "disabled"
    assert fake_github.cancelled  # run dibatalkan ke GitHub

    status = client.get("/api/status").get_json()
    assert status["session"]["status"] == "expired"
    assert status["session"]["active"] is False
    assert "kedaluwarsa" in status["session"]["status_label"].lower()

    # Idempoten: pemeriksaan berikutnya tidak memproses ulang / restart.
    with app.app_context():
        assert rdp.expire_due_sessions() == []
    assert len(fake_github.dispatched) == 1


def test_auto_run_restarts_six_hour_session_once(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    first = start_with(client, csrf, duration_minutes=360, auto_run_enabled=True, persistent_enabled=True)
    fake_github.mark_ready(FULL_NAME)
    client.get("/api/status")
    force_expired(app, first["id"])

    result = rdp_scheduler.tick(app)
    assert result["expired"] == [first["id"]]
    assert len(result["started"]) == 1

    old = session_row(app, user_id, first["id"])
    assert old["status"] == "expired"
    assert old["auto_run_state"] == "completed"

    new = session_row(app, user_id)
    assert new["id"] != first["id"]
    assert new["duration_minutes"] == 360
    assert new["auto_run_enabled"] == 1
    assert new["auto_run_state"] == "armed"
    assert new["restart_attempt"] == 1
    assert new["parent_session_id"] == first["id"]
    assert new["persistent_enabled"] == 1
    assert len(fake_github.dispatched) == 2
    assert (FULL_NAME, first["run_id"]) in fake_github.cancelled

    # Tick berikutnya tidak membuat duplikat (klaim atomik + sesi baru aktif).
    rdp_scheduler.tick(app)
    with app.app_context():
        count = db.query_one("SELECT COUNT(*) AS c FROM rdp_sessions WHERE user_id = ?", (user_id,))["c"]
    assert count == 2
    assert len(fake_github.dispatched) == 2


def test_auto_run_restarts_when_workflow_completes_at_expiry(app, client, fake_github):
    """Workflow selesai sendiri tepat saat masa aktif habis (loop runner /
    timeout job GitHub): sesi completed+armed dipromosikan lalu di-restart."""
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    first = start_with(client, csrf, duration_minutes=360, auto_run_enabled=True)
    fake_github.mark_ready(FULL_NAME)
    client.get("/api/status")

    run = fake_github.run_for(FULL_NAME)
    run["status"] = "completed"
    run["conclusion"] = "success"
    client.get("/api/status")  # sync DB -> completed
    assert session_row(app, user_id, first["id"])["status"] == "completed"
    force_expired(app, first["id"])

    result = rdp_scheduler.tick(app)
    assert result["expired"] == [first["id"]]
    assert len(result["started"]) == 1
    assert len(fake_github.dispatched) == 2


def test_auto_run_stops_when_account_banned(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    first = start_with(client, csrf, duration_minutes=360, auto_run_enabled=True)
    fake_github.mark_ready(FULL_NAME)
    client.get("/api/status")
    force_expired(app, first["id"])
    with app.app_context():
        db.execute("UPDATE users SET status = 'banned' WHERE id = ?", (user_id,))

    rdp_scheduler.tick(app)

    old = session_row(app, user_id, first["id"])
    assert old["auto_run_state"] == "failed"
    assert "banned" in (old["auto_run_last_error"] or "").lower()
    assert len(fake_github.dispatched) == 1


def test_manual_stop_disables_auto_run(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    first = start_with(client, csrf, duration_minutes=360, auto_run_enabled=True)
    fake_github.mark_ready(FULL_NAME)
    client.get("/api/status")

    response = client.post("/api/stop", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 200

    row = session_row(app, user_id, first["id"])
    assert row["auto_run_enabled"] == 0
    assert row["auto_run_state"] == "disabled"
    assert row["cancel_requested"] == 1

    force_expired(app, first["id"])
    rdp_scheduler.tick(app)
    assert len(fake_github.dispatched) == 1  # tidak restart setelah STOP manual


def test_auto_run_endpoint_only_for_six_hours(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    start_with(client, csrf, duration_minutes=60)

    rejected = client.post("/api/auto-run", json={"enabled": True}, headers={"X-CSRF-Token": csrf})
    assert rejected.status_code == 400

    client.post("/api/stop", headers={"X-CSRF-Token": csrf})
    second = start_with(client, csrf, duration_minutes=360, auto_run_enabled=False)
    enabled = client.post("/api/auto-run", json={"enabled": True}, headers={"X-CSRF-Token": csrf})
    assert enabled.status_code == 200, enabled.get_json()
    assert enabled.get_json()["session"]["auto_run_enabled"] is True
    assert enabled.get_json()["session"]["auto_run_state"] == "armed"

    disabled = client.post("/api/auto-run", json={"enabled": False}, headers={"X-CSRF-Token": csrf})
    assert disabled.get_json()["session"]["auto_run_enabled"] is False
    assert second["id"] == enabled.get_json()["session"]["id"]


def test_persistent_toggle_keeps_data_and_storage_id(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)

    enabled = client.post("/api/persistent", json={"enabled": True}, headers={"X-CSRF-Token": csrf})
    assert enabled.status_code == 200, enabled.get_json()
    storage_id = enabled.get_json()["persistent"]["storage_id"]
    assert storage_id

    disabled = client.post("/api/persistent", json={"enabled": False}, headers={"X-CSRF-Token": csrf})
    payload = disabled.get_json()["persistent"]
    assert payload["enabled"] is False
    # Nonaktif tidak menghapus identitas/data: storage_id sama.
    assert payload["storage_id"] == storage_id
    assert "tidak dihapus" in disabled.get_json()["message"] or "dipertahankan" in disabled.get_json()["message"]


def test_persistent_reset_deletes_only_own_data(app, client, fake_github):
    alice_id, alice_csrf = login_client(app, client)
    save_config(client, csrf=alice_csrf, rdp_password=PASSWORD)
    client.post("/api/persistent", json={"enabled": True}, headers={"X-CSRF-Token": alice_csrf})

    bob_id, bob_csrf = login_client(app, client, login="bob", github_id=2)
    assert save_config(client, csrf=bob_csrf, rdp_password=PASSWORD).status_code == 200
    client.post("/api/persistent", json={"enabled": True}, headers={"X-CSRF-Token": bob_csrf})

    with app.app_context():
        rdp_storage.save_archive(alice_id, make_persistent_zip({"desktop/catatan.txt": "milik alice"}))
        rdp_storage.save_archive(bob_id, make_persistent_zip({"desktop/catatan.txt": "milik bob"}))

    # Bob kembali login sebagai alice untuk reset miliknya sendiri:
    _alice2, alice_csrf2 = login_client(app, client)

    unconfirmed = client.post("/api/persistent/reset", json={}, headers={"X-CSRF-Token": alice_csrf2})
    assert unconfirmed.status_code == 400

    before = client.get("/api/persistent").get_json()["persistent"]
    reset = client.post("/api/persistent/reset", json={"confirm": True}, headers={"X-CSRF-Token": alice_csrf2})
    assert reset.status_code == 200, reset.get_json()
    assert reset.get_json()["deleted_files"] == 1
    with app.app_context():
        assert rdp_storage.read_archive(alice_id) is None
        bob_data = rdp_storage.read_archive(bob_id)
    # Data bob tidak tersentuh.
    assert bob_data is not None
    with zipfile.ZipFile(io.BytesIO(bob_data)) as archive:
        assert archive.read("persistent-data/desktop/catatan.txt") == b"milik bob"

    after = reset.get_json()["persistent"]
    assert after["file_count"] == 0
    assert after["size_bytes"] == 0
    assert after["storage_id"] != before["storage_id"]  # dirotasi setelah reset


def test_persistent_reset_blocked_while_session_active(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    client.post("/api/persistent", json={"enabled": True}, headers={"X-CSRF-Token": csrf})
    start_with(client, csrf, duration_minutes=60)

    response = client.post("/api/persistent/reset", json={"confirm": True}, headers={"X-CSRF-Token": csrf})
    assert response.status_code == 409


def test_status_payload_exposes_durations_and_persistent(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD, session_minutes="60")

    status = client.get("/api/status").get_json()
    assert [d["minutes"] for d in status["durations"]] == [10, 20, 60, 120, 180, 240, 300, 360]
    assert status["default_duration_minutes"] == 60
    assert status["auto_run_duration_minutes"] == 360
    assert status["persistent"]["enabled"] is False


def test_default_duration_rounds_legacy_value_up_to_preset(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD, session_minutes="350")
    with app.app_context():
        assert rdp.default_duration_minutes(user_id) == 360


def test_native_start_without_persistent_field_keeps_stored_preference(app, client, fake_github):
    """Form launch native tidak berisi checkbox persistent; START native
    tidak boleh mematikan preferensi tersimpan secara tak sengaja."""
    user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    client.post("/api/persistent", json={"enabled": True}, headers={"X-CSRF-Token": csrf})

    response = client.post(
        "/dashboard/start",
        data={"csrf_token": csrf, "duration_minutes": "60"},
        follow_redirects=True,
    )
    assert response.status_code == 200
    row = session_row(app, user_id)
    assert row["persistent_enabled"] == 1
    assert fake_github.secrets[FULL_NAME]["PERSISTENT_ENABLED"] == "1"


def test_dashboard_renders_duration_autorun_and_persistent_controls(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)

    body = client.get("/rdp").get_data(as_text=True)
    for label in ("10 menit", "20 menit", "1 jam", "6 jam"):
        assert label in body
    # Pilihan durasi kini satu dropdown ringkas, bukan banyak tombol.
    assert 'name="duration_minutes"' in body
    assert "<select" in body
    assert "data-duration-option" not in body
    assert "data-auto-run-toggle" in body
    assert "data-session-countdown" in body
    assert "Simpan Data RDP" in body
    assert "data-persistent-toggle" in body
    assert "Reset Data RDP" in body

    control = client.get("/control").get_data(as_text=True)
    assert 'data-action="start"' in control
    assert 'data-action="stop"' in control
    assert 'data-action="restart"' in control

    summary = client.get("/dashboard").get_data(as_text=True)
    assert "data-res-ram-percent" in summary
    assert "data-res-disk-percent" in summary
    assert "data-action-form" not in summary  # Dashboard tidak lagi memuat tombol kontrol
