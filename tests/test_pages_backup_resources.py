"""Struktur halaman terpisah: Dashboard resource, RDP, Kontrol, Activity, Backup."""

from __future__ import annotations

import io
import zipfile

from conftest import login_client, make_persistent_zip, save_config

from web import db, rdp, rdp_storage

PASSWORD = "VeryStrongPassword1"
FULL_NAME = "alice/kochengsdex-rdp"


def seed_archive(app, user_id, files):
    with app.app_context():
        rdp_storage.save_archive(user_id, make_persistent_zip(files))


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
    assert "Buat Backup" in backup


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
    seed_archive(
        app,
        user_id,
        {"desktop/a.txt": "12345", "docs/b.md": "123"},
    )
    fake_github.seed_repo(FULL_NAME)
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
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    seed_archive(
        app,
        user_id,
        {"desktop/catatan.txt": "isi-catatan", "kochengsdex-data/app/config.txt": "cfg"},
    )

    created = client.post("/api/backups/create", json={}, headers={"X-CSRF-Token": csrf})
    assert created.status_code == 200, created.get_json()
    name = created.get_json()["name"]
    with app.app_context():
        backup_path = rdp_storage.backup_root(user_id) / name
        zip_bytes = backup_path.read_bytes()
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
        names = archive.namelist()
    assert "persistent-data/desktop/catatan.txt" in names
    assert "persistent-data/kochengsdex-data/app/config.txt" in names

    listing = client.get("/api/backups").get_json()
    assert [b["name"] for b in listing["backups"]] == [name]
    assert listing["backups"][0]["created_at"]

    # Ubah arsip aktif, lalu restore harus mengembalikan isi backup.
    seed_archive(app, user_id, {"desktop/catatan.txt": "berubah"})
    restored = client.post("/api/backups/restore", json={"name": name}, headers={"X-CSRF-Token": csrf})
    assert restored.status_code == 200, restored.get_json()
    with app.app_context():
        data = rdp_storage.read_archive(user_id)
    assert data is not None
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        assert archive.read("persistent-data/desktop/catatan.txt") == b"isi-catatan"

    deleted = client.post("/api/backups/delete", json={"name": name}, headers={"X-CSRF-Token": csrf})
    assert deleted.status_code == 200
    with app.app_context():
        assert not (rdp_storage.backup_root(user_id) / name).exists()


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
    blocked = client.post("/api/backups/create", json={}, headers={"X-CSRF-Token": csrf})
    assert blocked.status_code == 409


def test_backup_requires_existing_persistent_data(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)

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


def test_setup_script_syncs_downloads_and_detects_changes():
    """Regresi bug utama: Downloads tidak termasuk sumber sinkronisasi, dan
    snapshot hanya berkala sehingga file baru hilang saat STOP cepat."""
    from pathlib import Path

    setup = (Path(__file__).resolve().parent.parent / "rdp" / "scripts" / "setup.ps1").read_text(encoding="utf-8")
    assert "C:\\Users\\$user\\Downloads" in setup
    assert "C:\\Users\\$user\\Desktop" in setup
    assert "C:\\Users\\$user\\Documents" in setup
    assert "Get-PersistentFingerprint" in setup
    # Loop memeriksa perubahan tiap 15 detik (bukan hanya snapshot berkala).
    assert "Min(15" in setup


def test_outdated_template_is_reuploaded_on_start(app, client, fake_github):
    """Repository lama dengan marker template v1 menerima setup.ps1 baru
    pada START berikutnya, tanpa menimpa connection.json/persistent-data."""
    import json as _json

    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    fake_github.seed_repo(
        FULL_NAME,
        files={
            ".kochengsdex.json": _json.dumps({"managed_by": "x", "template_version": 1}),
            "scripts/setup.ps1": "OLD-TEMPLATE",
            ".github/workflows/kochengsdex-rdp.yml": "x",
            "connection.json": "sentinel-connection",
            "persistent-data/downloads/test-persistent.txt": "isi-file",
        },
    )
    with app.app_context():
        db.execute("UPDATE rdp_configs SET setup_state = 'provisioned' WHERE user_id = ?", (user_id,))

    start_plain(client, csrf, duration_minutes=60)

    files = fake_github.files[FULL_NAME]
    assert "Downloads" in files["scripts/setup.ps1"].decode()
    marker = _json.loads(files[".kochengsdex.json"])
    assert marker["template_version"] == 25
    assert files["connection.json"] == b"sentinel-connection"
    assert files["persistent-data/downloads/test-persistent.txt"] == b"isi-file"


def test_resources_status_unavailable_then_ok_then_stale(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    start_plain(client, csrf, duration_minutes=60)

    active_no_metrics = client.get("/api/status").get_json()["resources"]
    assert active_no_metrics["session"]["active"] is True
    assert active_no_metrics["cpu"]["status"] == "unavailable"
    assert active_no_metrics["cpu"]["load_percent"] is None

    fake_github.mark_ready(FULL_NAME)
    ok = client.get("/api/status").get_json()["resources"]
    assert ok["cpu"]["status"] == "ok"
    assert ok["ram"]["status"] == "ok"
    assert ok["session"]["ip"] == "100.99.1.2"

    from datetime import datetime, timedelta, timezone

    stale_at = (datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat(timespec="seconds")
    with app.app_context():
        db.execute("UPDATE rdp_sessions SET runner_metrics_at = ? WHERE user_id = ?", (stale_at, user_id))
    stale = client.get("/api/status").get_json()["resources"]
    assert stale["ram"]["status"] == "stale"


def test_backup_auto_preferences_and_scheduler_creation(app, client, fake_github):
    from web import backup as backup_service

    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    seed_archive(app, user_id, {"downloads/test-persistent.txt": "isi"})

    bad = client.post(
        "/api/backups/preferences",
        json={"enabled": True, "interval_minutes": "custom", "custom_minutes": "bukan-angka"},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad.status_code == 400

    saved = client.post(
        "/api/backups/preferences",
        json={"enabled": True, "interval_hours": 6},
        headers={"X-CSRF-Token": csrf},
    )
    assert saved.status_code == 200, saved.get_json()
    assert saved.get_json()["preferences"]["auto_enabled"] is True

    with app.app_context():
        created = backup_service.maybe_auto_backups()
        assert len(created) == 1
        # Klaim DB: panggilan berikutnya dalam interval yang sama tidak membuat duplikat.
        assert backup_service.maybe_auto_backups() == []
        row = db.query_one("SELECT backup_auto_last_at FROM rdp_configs WHERE user_id = ?", (user_id,))
        assert row["backup_auto_last_at"]


def test_backup_interval_presets_with_empty_custom_minutes(app, client, fake_github):
    """Regresi bug interval: payload UI selalu menyertakan custom_minutes
    (kosong saat preset dipilih) — preset tidak boleh tertimpa nilai itu."""
    from web import backup as backup_service

    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)

    for preset in backup_service.AUTO_INTERVAL_PRESETS_MINUTES:
        saved = client.post(
            "/api/backups/preferences",
            json={"enabled": True, "interval_minutes": preset, "custom_minutes": ""},
            headers={"X-CSRF-Token": csrf},
        )
        assert saved.status_code == 200, (preset, saved.get_json())
        prefs = saved.get_json()["preferences"]
        assert prefs["interval_minutes"] == preset
        assert prefs["is_custom"] is False
        with app.app_context():
            row = db.query_one("SELECT backup_auto_interval_minutes FROM rdp_configs WHERE user_id = ?", (user_id,))
            assert row["backup_auto_interval_minutes"] == preset

    # Nilai custom lama yang tertinggal tidak boleh menimpa preset baru.
    stale = client.post(
        "/api/backups/preferences",
        json={"enabled": True, "interval_minutes": 10, "custom_minutes": "777"},
        headers={"X-CSRF-Token": csrf},
    )
    assert stale.get_json()["preferences"]["interval_minutes"] == 10

    custom = client.post(
        "/api/backups/preferences",
        json={"enabled": True, "interval_minutes": "custom", "custom_minutes": "45"},
        headers={"X-CSRF-Token": csrf},
    )
    assert custom.status_code == 200, custom.get_json()
    assert custom.get_json()["preferences"]["interval_minutes"] == 45
    assert custom.get_json()["preferences"]["is_custom"] is True


def test_auto_restore_preference_reaches_runner_secret(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)

    saved = client.post(
        "/api/backups/preferences",
        json={"enabled": True, "interval_minutes": 30, "custom_minutes": "", "auto_restore_enabled": False},
        headers={"X-CSRF-Token": csrf},
    )
    assert saved.status_code == 200, saved.get_json()
    assert saved.get_json()["preferences"]["auto_restore_enabled"] is False

    session = start_plain(client, csrf, duration_minutes=60, persistent_enabled=True)
    assert session["persistent_enabled"] is True
    secrets = fake_github.secrets[FULL_NAME]
    assert secrets["PERSISTENT_ENABLED"] == "1"
    assert secrets["PERSISTENT_RESTORE_ENABLED"] == "0"

    # Tanpa preferensi eksplisit, restore kembali mengikuti simpanan (off).
    with app.app_context():
        row = db.query_one("SELECT backup_auto_restore_enabled FROM rdp_sessions WHERE id = ?", (session["id"],))
        assert row["backup_auto_restore_enabled"] == 0


def test_backup_page_shows_summary_and_auto_settings(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    seed_archive(app, user_id, {"a.txt": "x"})
    with app.app_context():
        rdp_storage.create_backup(user_id)

    body = client.get("/backup").get_data(as_text=True)
    assert "Backup Terakhir" in body
    assert "Ukuran Data Tersimpan" in body
    assert "Jumlah Backup" in body
    assert "backup-" in body
    assert "Backup Otomatis" in body
    assert "data-backup-auto-restore-toggle" in body
    assert "Buat Backup" in body
