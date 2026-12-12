"""WIB display standardization, exact footer, button spacing, custom backup intervals."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from conftest import login_client, make_persistent_zip, save_config

from web import backup as backup_service
from web import db, rdp_storage

ROOT = Path(__file__).resolve().parent.parent
FULL_NAME = "alice/kochengsdex-rdp"


def _footer_lines(body: str) -> str:
    match = re.search(r'<footer class="site-footer.*?</footer>', body, re.S)
    assert match, "footer tidak ditemukan"
    text = re.sub(r"<[^>]+>", " ", match.group(0))
    return " ".join(text.split())


def test_footer_exactly_two_lines_on_public_and_app_pages(app, client, fake_github):
    login_client(app, client)
    save_config(client)

    for path in ("/dashboard", "/rdp", "/control", "/activity", "/backup"):
        body = client.get(path).get_data(as_text=True)
        assert _footer_lines(body) == "Kochengsdex Dikembangkan bersama Kocheng's | Sahabat AI Nusantara", path
        assert "©" not in _footer_lines(body)

    # Halaman publik (login, sebelum masuk) memakai footer yang sama persis.
    with client.session_transaction() as sess:
        sess.clear()
    login_page = client.get("/login").get_data(as_text=True)
    assert _footer_lines(login_page) == "Kochengsdex Dikembangkan bersama Kocheng's | Sahabat AI Nusantara"


def test_human_dt_renders_wib(app):
    with app.app_context():
        from flask import render_template_string

        rendered = render_template_string("{{ value|human_dt }}", value="2026-12-11T09:30:00+00:00")
        assert rendered == "11 Desember 2026, 16.30 WIB"
        # Pergantian hari/bulan: 31 Des 17:30 UTC -> 1 Jan 00:30 WIB tahun berikutnya.
        rendered = render_template_string("{{ value|human_dt }}", value="2026-12-31T17:30:00+00:00")
        assert rendered == "1 Januari 2027, 00.30 WIB"
        # Timestamp tersimpan tetap UTC absolut (tanpa offset ganda).
        assert db.parse_iso("2026-12-11T09:30:00+00:00").hour == 9


def _seed_archive(app, user_id, files=None):
    with app.app_context():
        rdp_storage.save_archive(
            user_id,
            make_persistent_zip(files or {"desktop/a.txt": "x"}),
        )


def test_activity_and_backup_pages_show_wib(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password="VeryStrongPassword1")
    with app.app_context():
        db.execute(
            "INSERT INTO activity_logs (user_id, level, source, message, created_at) VALUES (?, 'success', 'backup', 'Backup dibuat', ?)",
            (user_id, "2026-12-11T09:30:00+00:00"),
        )

    activity = client.get("/activity").get_data(as_text=True)
    assert "11 Desember 2026, 16.30 WIB" in activity

    _seed_archive(app, user_id)
    created = client.post("/api/backups/create", json={}, headers={"X-CSRF-Token": csrf})
    assert created.status_code == 200
    backup_page = client.get("/backup").get_data(as_text=True)
    assert "Backup Terakhir" in backup_page
    assert "WIB" in backup_page  # waktu backup terakhir & daftar memakai human_dt WIB


def test_button_spacing_css_contract():
    css = (ROOT / "static" / "css" / "style.css").read_text(encoding="utf-8")
    block = css.split("/* --- Jarak tombol konsisten di seluruh halaman --- */", 1)[1]
    for selector in (
        ".page-actions",
        ".control-actions",
        ".connection-actions",
        ".card-links",
        ".confirm-actions",
        ".form-actions",
        ".form-row",
        ".log-tools",
        ".persistent-actions",
        ".backup-row-actions",
    ):
        assert selector in block, selector
    assert "flex-wrap: wrap" in block
    assert "gap: 12px" in block
    assert ".btn { min-height: 40px; }" in block
    assert ".data-table .btn" in block


def test_backup_interval_presets_and_custom_validation(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, rdp_password="VeryStrongPassword1")

    for minutes in (5, 10, 15, 30, 60, 120, 360, 720, 1440):
        response = client.post(
            "/api/backups/preferences",
            json={"enabled": True, "interval_minutes": minutes},
            headers={"X-CSRF-Token": csrf},
        )
        assert response.status_code == 200, (minutes, response.get_json())
        assert response.get_json()["preferences"]["interval_minutes"] == minutes
        assert response.get_json()["preferences"]["is_custom"] is False

    custom = client.post(
        "/api/backups/preferences",
        json={"enabled": True, "interval_minutes": "custom", "custom_minutes": "45"},
        headers={"X-CSRF-Token": csrf},
    )
    assert custom.status_code == 200
    prefs = custom.get_json()["preferences"]
    assert prefs["interval_minutes"] == 45
    assert prefs["is_custom"] is True
    assert prefs["interval_label"] == "45 menit"

    for invalid in ("0", "-5", "10081", "abc", "12.5"):
        response = client.post(
            "/api/backups/preferences",
            json={"enabled": True, "interval_minutes": "custom", "custom_minutes": invalid},
            headers={"X-CSRF-Token": csrf},
        )
        assert response.status_code == 400, (invalid, response.get_json())


def test_backup_interval_change_applies_immediately(app, client, fake_github):
    """Memendekkan interval saat auto-backup aktif langsung dipakai scheduler
    pada pemeriksaan berikutnya (tanpa menunggu throttle lama)."""
    from web import backup as backup_module

    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password="VeryStrongPassword1")
    _seed_archive(app, user_id)

    client.post(
        "/api/backups/preferences",
        json={"enabled": True, "interval_minutes": 1440},
        headers={"X-CSRF-Token": csrf},
    )
    with app.app_context():
        # Terakhir jalan 2 jam lalu: belum jatuh tempo untuk interval 24 jam.
        past = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat(timespec="seconds")
        db.execute("UPDATE rdp_configs SET backup_auto_last_at = ? WHERE user_id = ?", (past, user_id))
        assert backup_module.maybe_auto_backups() == []

        # Pendekkan ke 60 menit: sekarang 2 jam > interval -> langsung dibuat.
        backup_module.set_backup_preferences(user_id, {"interval_minutes": 60})
        created = backup_module.maybe_auto_backups()
        assert len(created) == 1


def test_auto_backup_failure_is_recorded(app, client, fake_github, monkeypatch):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password="VeryStrongPassword1")
    _seed_archive(app, user_id)

    def failing_backup(user_id_arg):
        raise ValueError("Storage panel sedang tidak dapat ditulis (uji).")

    monkeypatch.setattr(rdp_storage, "create_backup", failing_backup)

    with app.app_context():
        prefs = backup_service.set_backup_preferences(user_id, {"enabled": True, "interval_minutes": 60})
        assert prefs["interval_minutes"] == 60
        result = backup_service.maybe_auto_backups()
        assert result == []
        after = backup_service.backup_preferences(user_id)
        assert after["last_status"] == "failed"
        assert after["last_error"]


def test_auto_backup_skips_while_operation_lock_held(app, client, fake_github):
    from web import backup as backup_module

    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password="VeryStrongPassword1")
    _seed_archive(app, user_id)
    client.post(
        "/api/backups/preferences",
        json={"enabled": True, "interval_minutes": 5},
        headers={"X-CSRF-Token": csrf},
    )

    assert backup_module._operation_lock.acquire(blocking=False)
    try:
        with app.app_context():
            assert backup_module.maybe_auto_backups() == []
            prefs = backup_module.backup_preferences(user_id)
            assert prefs["last_status"] is None  # dilewati, bukan dicatat gagal
    finally:
        backup_module._operation_lock.release()
