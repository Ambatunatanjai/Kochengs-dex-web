"""Regresi untuk audit live-update: urutan skrip, activity, log, sinkronisasi.

Akar bug historis: app.js (penyedia window.KDS) dimuat paling akhir di
<body>, sehingga semua skrip halaman yang memakai `defer` dieksekusi
lebih dulu, melihat window.KDS === undefined, lalu berhenti. Polling
activity/log, tombol salin identitas, pause log, dan tombol
"Sinkronkan file" mati total sampai halaman dimuat ulang secara manual
(itu pun hanya menampilkan render server).
"""

from __future__ import annotations

from pathlib import Path

from conftest import login_client, save_config
from test_provisioning import FULL_NAME, PASSWORD, start

ROOT = Path(__file__).resolve().parent.parent


def _logged_in_ready(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    assert save_config(client, csrf=csrf, rdp_password=PASSWORD).status_code == 200
    start(client, csrf)
    fake_github.mark_ready(FULL_NAME)
    client.get("/api/status")  # sinkronkan status sesi ke DB
    return user_id, csrf


def test_app_js_is_loaded_once_and_before_page_scripts(app, client, fake_github):
    _logged_in_ready(app, client, fake_github)
    cases = {
        "/dashboard": "js/summary.js",
        "/control": "js/dashboard.js",
        "/rdp": "js/rdp.js",
        "/monitor": "js/monitor.js",
        "/repository": "js/repository.js",
        "/settings": "js/settings.js",
    }
    for path, page_script in cases.items():
        body = client.get(path).get_data(as_text=True)
        assert body.count("js/app.js") == 1, path
        assert body.index("js/app.js") < body.index(page_script), path


def test_activity_payloads_include_unique_ids(app, client, fake_github):
    _logged_in_ready(app, client, fake_github)

    activity = client.get("/api/activity?limit=50").get_json()["activity"]
    assert activity, "start/config harus menghasilkan activity"
    ids = [row["id"] for row in activity]
    assert all(isinstance(row_id, int) for row_id in ids)
    assert len(ids) == len(set(ids))

    status_activity = client.get("/api/status").get_json()["activity"]
    status_ids = [row["id"] for row in status_activity]
    assert all(isinstance(row_id, int) for row_id in status_ids)
    assert len(status_ids) == len(set(status_ids))


def test_logs_pagination_offset_limit(app, client, fake_github):
    _logged_in_ready(app, client, fake_github)
    fake_github.log_text = "\n".join(f"baris-{i}" for i in range(10))

    payload = client.get("/api/logs?offset=2&limit=3").get_json()
    assert payload["available"] is True
    assert payload["lines"] == ["baris-2", "baris-3", "baris-4"]
    assert payload["line_count"] == 10
    assert payload["total_lines"] == 10
    assert payload["start_index"] == 2

    # Tanpa parameter, perilaku lama tetap: ekor log lengkap (default).
    default = client.get("/api/logs").get_json()
    assert default["lines"][0] == "baris-0"
    assert default["line_count"] == 10


def test_logs_cache_is_not_served_while_run_active(app, client, fake_github):
    _logged_in_ready(app, client, fake_github)
    app.config["LOG_CACHE_SECONDS"] = 600

    first = client.get("/api/logs").get_json()
    assert first["available"] is True  # live_steps (arsip belum ada)

    def jobs_with_new_step(full_name, run_id):
        return [
            {
                "name": "desktop",
                "status": "in_progress",
                "steps": [
                    {"name": "Tahap lama", "status": "completed"},
                    {"name": "TAHAP BARU UNTUK LIVE", "status": "in_progress"},
                ],
            }
        ]

    fake_github.get_run_jobs = jobs_with_new_step
    second = client.get("/api/logs").get_json()
    assert "TAHAP BARU UNTUK LIVE" in "\n".join(second["lines"])


def test_sync_endpoint_reports_actual_result_and_activity(app, client, fake_github):
    _user_id, csrf = _logged_in_ready(app, client, fake_github)

    response = client.post("/api/repository/sync", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["ok"] is True
    assert payload["message"]

    activity = client.get("/api/activity?limit=5").get_json()["activity"]
    assert activity[0]["source"] == "repository"
    assert activity[0]["id"] is not None


def test_frontend_live_update_contracts():
    """Kontrak statis JS/CSS untuk bug yang diuji manual di browser."""
    app_js = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    dashboard_js = (ROOT / "static" / "js" / "dashboard.js").read_text(encoding="utf-8")
    monitor_js = (ROOT / "static" / "js" / "monitor.js").read_text(encoding="utf-8")
    repository_js = (ROOT / "static" / "js" / "repository.js").read_text(encoding="utf-8")
    css = (ROOT / "static" / "css" / "style.css").read_text(encoding="utf-8")

    # Salin: toast sukses hanya bila execCommand benar-benar berhasil.
    assert 'document.execCommand("copy")' in app_js
    assert "copied = " in app_js

    # Pause log membekukan render dan memakai ikon play/aria-pressed.
    assert "setLogPaused" in app_js
    assert "pendingLogs" in monitor_js
    assert "ticking" in monitor_js

    # Identity copy membaca teks yang ditampilkan (fallback DOM).
    assert "displayedValue" in dashboard_js

    # Sinkronisasi: kunci tombol, timeout khusus, activity ikut disegarkan.
    assert "timeoutMs: 120000" in repository_js
    assert "loadActivity()" in repository_js

    # Hamburger bertumpuk vertikal, bukan flex-row.
    assert ".mobile-topbar .nav-toggle { flex-direction: column" in css
