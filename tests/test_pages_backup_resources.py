"""Struktur halaman terpisah: Dashboard resource, RDP, Kontrol, Activity, Backup."""

from __future__ import annotations

import io
import zipfile

from conftest import login_client, save_config

from web import db, rdp

PASSWORD = "VeryStrongPassword1"
FULL_NAME = "alice/kochengsdex-rdp"


def start_plain(client, csrf, **payload):
    response = client.post("/api/start", json=payload, headers={"X-CSRF-Token": csrf})
    assert response.status_code == 202, response.get_json()
    return response.get_json()["session"]


def test_pages_separated_and_nav_links(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)

    dashboard = client.get("/dashboard").get_data(as_text=True)
    assert "START RDP" not in dashboard
    assert "data-res-cpu-percent" in dashboard
    for href in ("/rdp", "/control", "/activity", "/backup"):
        assert href in dashboard

    rdp_page = client.get("/rdp").get_data(as_text=True)
    assert 'name="duration_minutes"' in rdp_page
    assert 'data-action="start"' not in rdp_page

    control = client.get("/control").get_data(as_text=True)
    assert 'data-action="start"' in control
    assert 'data-action="stop"' in control
    assert 'data-action="restart"' in control
    assert "data-phase-list" in control

    activity = client.get("/activity").get_data(as_text=True)
    assert "data-activity-list" in activity

    backup = client.get("/backup").get_data(as_text=True)
    assert "Buat Backup Sekarang" in backup


def test_preferences_endpoint_and_start_uses_preferences(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)

    saved = client.post(
        "/api/rdp/preferences",
        json={"duration_minutes": 360, "auto_run_enabled": True},
        headers={"X-CSRF-Token": csrf},
    )
    assert saved.status_code == 200, saved.get_json()
    assert saved.get_json()["preferences"]["duration_minutes"] == 360
    assert saved.get_json()["preferences"]["auto_run_enabled"] is True

    session = start_plain(client, csrf)
    assert session["duration_minutes"] == 360
    assert session["auto_run_enabled"] is True
    assert fake_github.secrets[FULL_NAME]["SESSION_MINUTES"] == "360"


def test_preferences_rejects_invalid_and_forces_autorun_off(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)

    bad = client.post(
        "/api/rdp/preferences",
        json={"duration_minutes": 45},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad.status_code == 400

    forced = client.post(
        "/api/rdp/preferences",
        json={"duration_minutes": 60, "auto_run_enabled": True},
        headers={"X-CSRF-Token": csrf},
    )
    assert forced.get_json()["preferences"]["auto_run_enabled"] is False


def test_native_preferences_form_stores_choice(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)

    response = client.post(
        "/rdp/preferences",
        data={"csrf_token": csrf, "duration_minutes": "120"},
        follow_redirects=True,
    )
    assert response.status_code == 200
    with app.app_context():
        row = db.query_one("SELECT preferred_duration_minutes FROM rdp_configs WHERE user_id = ?", (user_id,))
        assert row["preferred_duration_minutes"] == 120


def test_resources_payload_uses_runner_metrics(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)

    empty = client.get("/api/status").get_json()["resources"]
    assert empty["source"] == "standard"
    assert empty["ram"]["used_percent"] is None
    assert empty["cpu"]["load_percent"] is None
    assert empty["cpu"]["count"] == 4

    start_plain(client, csrf, duration_minutes=60)
    fake_github.mark_ready(FULL_NAME)
    resources = client.get("/api/status").get_json()["resources"]
    assert resources["source"] == "runner"
    assert resources["cpu"]["load_percent"] == 25.0
    assert resources["ram"]["used_percent"] == 50.0
    assert resources["disk"]["used_percent"] == 50.0
    assert resources["session"]["ip"] == "100.99.1.2"


def test_storage_refresh_reads_actual_repo_and_persistent_sizes(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    fake_github.seed_repo(
        FULL_NAME,
        files={"persistent-data/desktop/a.txt": "12345", "persistent-data/docs/b.md": "123"},
    )
    fake_github.repos[FULL_NAME]["size"] = 2048

    with app.app_context():
        refreshed = rdp.refresh_storage_caches(limit=5)
        row = db.query_one("SELECT * FROM rdp_configs WHERE user_id = ?", (user_id,))
    assert refreshed >= 1
    assert row["persistent_file_count"] == 2
    assert row["persistent_size_bytes"] == 8
    assert row["persistent_size_checked_at"]
    assert row["repo_size_kb"] == 2048
    assert row["repo_size_checked_at"]


def test_backup_create_list_restore_delete(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    fake_github.seed_repo(
        FULL_NAME,
        files={
            "persistent-data/desktop/catatan.txt": "isi-catatan",
            "persistent-data/kochengsdex-data/app/config.txt": "cfg",
        },
    )

    created = client.post("/api/backups/create", json={}, headers={"X-CSRF-Token": csrf})
    assert created.status_code == 200, created.get_json()
    name = created.get_json()["name"]
    zip_bytes = fake_github.files[FULL_NAME][f"backups/{name}"]
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
        names = archive.namelist()
    assert "persistent-data/desktop/catatan.txt" in names
    assert "persistent-data/kochengsdex-data/app/config.txt" in names

    listing = client.get("/api/backups").get_json()
    assert [b["name"] for b in listing["backups"]] == [name]
    assert listing["backups"][0]["created_at"]

    # Ubah data tersimpan, lalu restore harus mengembalikan isi arsip.
    fake_github.files[FULL_NAME]["persistent-data/desktop/catatan.txt"] = b"berubah"
    restored = client.post("/api/backups/restore", json={"name": name}, headers={"X-CSRF-Token": csrf})
    assert restored.status_code == 200, restored.get_json()
    assert fake_github.files[FULL_NAME]["persistent-data/desktop/catatan.txt"] == b"isi-catatan"

    deleted = client.post("/api/backups/delete", json={"name": name}, headers={"X-CSRF-Token": csrf})
    assert deleted.status_code == 200
    assert f"backups/{name}" not in fake_github.files[FULL_NAME]


def test_backup_rejects_traversal_and_blocks_while_active(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)

    traversal = client.post(
        "/api/backups/restore",
        json={"name": "../backup-20260101-000000.zip"},
        headers={"X-CSRF-Token": csrf},
    )
    assert traversal.status_code == 400

    start_plain(client, csrf, duration_minutes=60)
    fake_github.files[FULL_NAME]["persistent-data/a.txt"] = b"x"
    blocked = client.post("/api/backups/create", json={}, headers={"X-CSRF-Token": csrf})
    assert blocked.status_code == 409


def test_backup_requires_existing_persistent_data(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    fake_github.seed_repo(FULL_NAME)

    response = client.post("/api/backups/create", json={}, headers={"X-CSRF-Token": csrf})
    assert response.status_code == 400
    assert "Belum ada data" in response.get_json()["error"]


def test_activity_page_filters_by_level_source_and_query(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    with app.app_context():
        db.add_activity(user_id, "RDP dimulai untuk pengujian", "success", "session")
        db.add_activity(user_id, "Auto-run dijalankan", "warning", "session")
        db.add_activity(user_id, "Backup dibuat", "success", "backup")

    page = client.get("/activity?q=auto-run").get_data(as_text=True)
    assert "Auto-run dijalankan" in page
    assert "Backup dibuat" not in page

    errors = client.get("/api/activity?level=error").get_json()["activity"]
    assert all(row["level"] == "error" for row in errors)

    warnings = client.get("/api/activity?level=warning").get_json()["activity"]
    assert [row["message"] for row in warnings] == ["Auto-run dijalankan"]
