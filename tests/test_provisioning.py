from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from conftest import login_client, save_config

from web import db

PASSWORD = "VeryStrongPassword1"
FULL_NAME = "alice/kochengsdex-rdp"


def start(client, csrf):
    response = client.post("/api/start", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 202, response.get_json()
    return response.get_json()["session"]


def test_full_provisioning_flow(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    assert save_config(client, rdp_password=PASSWORD).status_code == 200

    session = start(client, csrf)
    assert session["active"] is True
    assert session["run_id"] is not None

    repo = fake_github.repos[FULL_NAME]
    assert repo["private"] is True
    assert repo["owner"]["login"] == "alice"

    files = fake_github.files[FULL_NAME]
    assert ".kochengsdex.json" in files
    assert ".github/workflows/kochengsdex-rdp.yml" in files
    assert "scripts/setup.ps1" in files
    assert "assets/kochengsdex-wallpaper.jpg" in files

    marker = json.loads(files[".kochengsdex.json"])
    assert marker["managed_by"] == "kochengsdex-web-control-panel"

    secrets = fake_github.secrets[FULL_NAME]
    assert secrets["RDP_PASSWORD"] == PASSWORD
    assert secrets["RDP_USER"] == "Kocheng"
    assert secrets["SESSION_MINUTES"] == "60"
    assert secrets["TS_AUTHKEY"].startswith("tskey-auth-")

    assert fake_github.workflow_permissions[FULL_NAME]["default_workflow_permissions"] == "write"
    assert fake_github.dispatched == [(FULL_NAME, "kochengsdex-rdp.yml", "main")]

    with app.app_context():
        row = db.query_one("SELECT * FROM rdp_sessions WHERE user_id = ?", (user_id,))
        assert row["run_id"] == session["run_id"]
        assert row["repo_full_name"] == FULL_NAME
        assert row["password_ciphertext"] is not None


def test_ready_connection_and_password_reveal(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    start(client, csrf)
    fake_github.mark_ready(FULL_NAME, ip="100.101.102.103")

    status = client.get("/api/status").get_json()
    session = status["session"]
    assert session["active"] is True
    assert session["connection_ready"] is True
    assert session["ip"] == "100.101.102.103"
    assert session["status_label"] == "RDP aktif"
    assert {phase["key"]: phase["state"] for phase in status["phases"]}["ready"] == "done"
    assert status["phases"][-1]["state"] == "done"

    hidden = client.get("/api/connection").get_json()
    assert hidden["available"] is True
    assert hidden["password"] is None
    assert hidden["password_available"] is False

    revealed = client.get("/api/connection?reveal=1").get_json()
    assert revealed["active"] is True
    assert revealed["password"] == PASSWORD
    assert revealed["username"] == "Kocheng"
    assert revealed["port"] == 3389

    with app.app_context():
        audit = db.query_one(
            "SELECT action FROM audit_logs WHERE user_id = ? AND action = 'connection_password_revealed'",
            (user_id,),
        )
        assert audit is not None


def test_workflow_logs_are_redacted(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    start(client, csrf)
    fake_github.mark_ready(FULL_NAME)

    fake_github.log_text = (
        "==> Creating the desktop account\n"
        f"password is {PASSWORD}\n"
        "TS_AUTHKEY=tskey-auth-secretsecret123456\n"
        "token ghp_abcdefghijklmnopqrstuvwxyz0123456789\n"
    )

    response = client.get("/api/logs")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["available"] is True
    text = "\n".join(payload["lines"])
    assert "[redacted]" in text
    assert PASSWORD not in text
    assert "tskey-auth-secretsecret" not in text
    assert "ghp_abcdefghijklmnopqrstuvwxyz" not in text

    body = response.get_data(as_text=True)
    assert PASSWORD not in body


def test_stop_requires_github_confirmation(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    start(client, csrf)
    fake_github.mark_ready(FULL_NAME)
    assert client.get("/api/status").get_json()["session"]["active"] is True

    response = client.post("/api/stop", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["confirmed"] is True
    assert payload["active"] is False
    assert fake_github.cancelled

    connection = client.get("/api/connection?reveal=1").get_json()
    assert connection["available"] is True
    assert connection["active"] is False
    assert connection["password"] is None

    status = client.get("/api/status").get_json()["session"]
    assert status["status"] == "completed"
    assert status["active"] is False
    assert status["status_label"] == "Sesi dihentikan"


def test_stop_does_not_claim_success_without_confirmation(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    start(client, csrf)
    fake_github.cancel_effective = False

    response = client.post("/api/stop", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["confirmed"] is False
    assert payload["active"] is True
    assert payload["status"] != "completed"
    assert "menunggu konfirmasi" in payload["message"].lower()

    fake_github.cancel_effective = True
    second = client.post("/api/stop", headers={"X-CSRF-Token": csrf}).get_json()
    assert second["confirmed"] is True


def test_restart_stops_then_dispatches_new_run(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    first = start(client, csrf)
    fake_github.mark_ready(FULL_NAME)

    response = client.post("/api/restart", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 202
    second = response.get_json()["session"]
    assert second["run_id"] != first["run_id"]
    assert len(fake_github.dispatched) == 2
    assert len(fake_github.cancelled) == 1


def test_sync_uploads_files_without_overwriting_connection(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client)
    start(client, csrf)
    fake_github.mark_ready(FULL_NAME)
    fake_github.files[FULL_NAME]["connection.json"] = b"sentinel-connection"

    response = client.post("/api/repository/sync", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["repository"]["full_name"] == FULL_NAME
    assert fake_github.files[FULL_NAME]["connection.json"] == b"sentinel-connection"
    assert ".github/workflows/kochengsdex-rdp.yml" in fake_github.files[FULL_NAME]


def test_active_session_blocks_sensitive_config_changes(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    start(client, csrf)

    changed = save_config(client, rdp_password="AnotherStrongPassword2")
    assert changed.status_code == 400
    assert "Hentikan sesi" in changed.get_json()["error"]

    deleted = client.post("/api/config/delete", headers={"X-CSRF-Token": csrf}, json={})
    assert deleted.status_code == 409


def test_delete_configuration_and_repository(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    assert client.post("/api/repository/sync", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert FULL_NAME in fake_github.repos

    response = client.post(
        "/api/config/delete",
        headers={"X-CSRF-Token": csrf},
        json={"delete_repository": "1"},
    )
    assert response.status_code == 200
    assert response.get_json()["repo_deleted"] is True
    assert FULL_NAME not in fake_github.repos

    with app.app_context():
        assert db.query_one("SELECT 1 FROM rdp_configs WHERE user_id = ?", (user_id,)) is None
        assert db.query_one("SELECT 1 FROM credentials WHERE user_id = ? AND kind = 'tailscale'", (user_id,)) is None
        assert (
            db.query_one("SELECT 1 FROM credentials WHERE user_id = ? AND kind = 'github_oauth'", (user_id,))
            is not None
        )

    status = client.get("/api/status").get_json()
    assert status["config"]["configured"] is False
    assert status["session"] is None


def test_stop_without_session_is_confirmed(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    response = client.post("/api/stop", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 200
    assert response.get_json()["confirmed"] is True


def test_second_start_is_rejected_while_active(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client)
    start(client, csrf)

    second = client.post("/api/start", headers={"X-CSRF-Token": csrf})
    assert second.status_code == 409
    assert "aktif" in second.get_json()["error"]


def test_stale_cancelling_session_without_run_is_cleared(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client)
    old = (datetime.now(timezone.utc) - timedelta(minutes=45)).isoformat(timespec="seconds")

    with app.app_context():
        cursor = db.execute(
            "INSERT INTO rdp_sessions (user_id, status, phase, progress_note, cancel_requested, created_at) "
            "VALUES (?, 'cancelling', 'cancelling', 'stuck', 1, ?)",
            (user_id, old),
        )
        stale_id = int(cursor.lastrowid)

    session = start(client, csrf)
    assert session["run_id"] is not None

    with app.app_context():
        stale = db.query_one("SELECT status, conclusion FROM rdp_sessions WHERE id = ?", (stale_id,))
        assert stale["status"] == "cancelled"
        assert stale["conclusion"] == "cancelled"


def test_stale_provisioning_session_is_marked_failed_in_status(app, client, fake_github):
    """Sesi provisioning yang thread-nya mati (restart proses) tidak boleh
    tampil macet selamanya: status berikutnya menandainya gagal + pesan."""
    user_id, _csrf = login_client(app, client)
    save_config(client)
    old = (datetime.now(timezone.utc) - timedelta(minutes=45)).isoformat(timespec="seconds")

    with app.app_context():
        db.execute(
            "INSERT INTO rdp_sessions (user_id, status, phase, progress_note, created_at) "
            "VALUES (?, 'provisioning', 'validating', 'Memvalidasi konfigurasi dan kredensial', ?)",
            (user_id, old),
        )

    status = client.get("/api/status").get_json()
    session = status["session"]
    assert session["status"] == "completed"
    assert session["conclusion"] == "failure"
    assert "tidak selesai" in (session["error"] or "")


def test_stop_confirmed_when_run_no_longer_exists_on_github(app, client, fake_github):
    """Bila run sudah tidak ada di GitHub (404), STOP harus terkonfirmasi
    dan sesi tidak boleh terbaca aktif lagi pada polling berikutnya."""
    _user_id, csrf = login_client(app, client)
    save_config(client)
    start(client, csrf)

    fake_github.runs[FULL_NAME] = []

    response = client.post("/api/stop", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["confirmed"] is True
    assert payload["active"] is False

    session = client.get("/api/status").get_json()["session"]
    assert session["status"] == "completed"
    assert session["active"] is False


def test_repository_overview_survives_workflow_list_failure(app, client, fake_github, monkeypatch):
    """Overview tidak boleh gagal total hanya karena daftar workflows gagal:
    runs tetap dikembalikan dan error utama tetap kosong."""
    from web.github import GitHubError

    _user_id, csrf = login_client(app, client)
    save_config(client)
    start(client, csrf)

    def failing_list_workflows(full_name):
        raise GitHubError("Server error", status=500)

    monkeypatch.setattr(fake_github, "list_workflows", failing_list_workflows)

    response = client.get("/api/repository?refresh=1")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["configured"] is True
    assert payload["error"] is None
    assert payload["workflows"] == []
    assert len(payload["runs"]) == 1


def test_native_dashboard_actions_work_without_javascript(app, client, fake_github):
    """START/STOP/RESTART jalur form native: tetap menjalankan aksi nyata
    ke backend dan menampilkan hasilnya lewat flash, tanpa JavaScript."""
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf)

    started = client.post("/dashboard/start", data={"csrf_token": csrf}, follow_redirects=True)
    assert started.status_code == 200
    # Mode sinkron pada tes: run langsung ditemukan sehingga pesannya
    # "Workflow RDP dijalankan."; mode async produksi memakai pesan
    # "Provisioning dimulai...". Keduanya bukti flash tampil.
    started_body = started.get_data(as_text=True)
    assert "Workflow RDP dijalankan" in started_body or "Provisioning dimulai" in started_body
    assert len(fake_github.dispatched) == 1

    stopped = client.post("/dashboard/stop", data={"csrf_token": csrf}, follow_redirects=True)
    assert stopped.status_code == 200
    assert "GitHub mengonfirmasi sesi RDP telah berhenti" in stopped.get_data(as_text=True)

    restarted = client.post("/dashboard/restart", data={"csrf_token": csrf}, follow_redirects=True)
    assert restarted.status_code == 200
    assert len(fake_github.dispatched) == 2


def test_repository_page_refresh_renders_runs_server_side(app, client, fake_github):
    """Tanpa JavaScript, ?refresh=1 me-render riwayat workflow dari server."""
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf)
    start(client, csrf)

    body = client.get("/repository?refresh=1").get_data(as_text=True)
    assert "#1001" in body
    assert "Kochengsdex RDP Session" in body


def test_missing_template_fails_before_creating_empty_repository(app, client, fake_github, tmp_path):
    """Template yang tidak terbaca harus gagal SEBELUM repository dibuat,
    bukan menyisakan repo kosong yang tampak berhasil dibuat."""
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf)
    app.config["RDP_TEMPLATE_DIR"] = str(tmp_path / "missing-template")

    start(client, csrf)

    assert FULL_NAME not in fake_github.repos
    assert fake_github.dispatched == []
    session = client.get("/api/status").get_json()["session"]
    assert session["status"] == "completed"
    assert "template" in (session["error"] or "").lower()


def test_existing_empty_repository_is_healed_on_start(app, client, fake_github):
    """Repository yang sudah ada tetapi kosong (setup_state terlanjur
    provisioned) harus diisi ulang file proyeknya saat START berikutnya."""
    user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf)
    fake_github.seed_repo(FULL_NAME)
    with app.app_context():
        db.execute("UPDATE rdp_configs SET setup_state = 'provisioned' WHERE user_id = ?", (user_id,))

    start(client, csrf)

    files = fake_github.files[FULL_NAME]
    assert ".github/workflows/kochengsdex-rdp.yml" in files
    assert "scripts/setup.ps1" in files
    assert len(fake_github.dispatched) == 1


def test_repository_page_renders_initial_activity_server_side(app, client, fake_github):
    """Aktivitas tampil langsung dari render server (tidak stuck di
    teks memuat), meski JavaScript tidak berjalan."""
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf)

    body = client.get("/repository").get_data(as_text=True)
    assert "Konfigurasi RDP berhasil disimpan." in body
    assert "Memuat aktivitas" not in body


def test_upload_verification_retries_until_files_visible(app, client, fake_github, monkeypatch):
    """GitHub API yang belum konsisten sesaat setelah upload tidak boleh
    menggagalkan START: verifikasi diulang otomatis sampai file terlihat."""
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf)

    state = {"uploaded": False, "setup_calls": 0}
    original_upload = fake_github.upload_files
    original_get = fake_github.get_file_text

    def upload_spy(full_name, files, message):
        state["uploaded"] = True
        return original_upload(full_name, files, message)

    def flaky_get(full_name, path, ref=None):
        if state["uploaded"] and path == "scripts/setup.ps1":
            state["setup_calls"] += 1
            if state["setup_calls"] <= 2:
                return None
        return original_get(full_name, path, ref)

    monkeypatch.setattr(fake_github, "upload_files", upload_spy)
    monkeypatch.setattr(fake_github, "get_file_text", flaky_get)

    start(client, csrf)

    assert len(fake_github.dispatched) == 1
    assert state["setup_calls"] >= 3


def test_logs_desktop_live_marker_maps_to_ready_phase(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf)
    start(client, csrf)
    fake_github.mark_ready(FULL_NAME)
    fake_github.log_text = "==> Desktop is live\nCONNECTION READY\n"

    payload = client.get("/api/logs").get_json()
    assert payload["available"] is True
    assert payload["phase"] == "ready"


def test_refresh_lock_contention_does_not_block_status(app, client, fake_github):
    """Bila refresh sesi lain sedang berjalan, /api/status harus tetap
    merespons segera dengan state DB — tidak antre di lock global."""
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf)
    start(client, csrf)

    from web import rdp as rdp_module

    assert rdp_module._refresh_lock.acquire(blocking=False)
    try:
        response = client.get("/api/status")
    finally:
        rdp_module._refresh_lock.release()
    assert response.status_code == 200
    assert response.get_json()["session"] is not None


def test_logs_fall_back_to_live_steps_while_run_in_progress(app, client, fake_github):
    """Selama arsip log belum tersedia (404 GitHub), panel menampilkan
    progres job/step langsung sebagai log hidup."""
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf)
    start(client, csrf)
    # log_text tetap None -> download arsip berstatus 404 seperti GitHub asli
    # saat run masih berjalan.

    payload = client.get("/api/logs").get_json()
    assert payload["available"] is True
    assert payload.get("live_steps") is True
    text = "\n".join(payload["lines"])
    assert "Job" in text
    assert "Start the Kochengsdex desktop" in text


def test_dashboard_server_renders_connection_identity_and_live_fallback(app, client, fake_github):
    """Identitas koneksi dirender server di halaman RDP saat sesi siap;
    halaman Kontrol (dan RDP) memiliki fallback auto-refresh tanpa JS."""
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password="VeryStrongPassword1")
    start(client, csrf)
    fake_github.mark_ready(FULL_NAME)
    client.get("/api/status")  # sinkronkan connection_ready ke DB

    body = client.get("/rdp").get_data(as_text=True)
    assert ">100.99.1.2<" in body
    assert "VeryStrongPassword1" in body
    assert "kochengsdex-1001" in body
    assert 'http-equiv="refresh"' in body
    assert "data-connection-body" in body and "data-connection-body hidden" not in body

    control = client.get("/control").get_data(as_text=True)
    assert 'http-equiv="refresh"' in control
    assert "data-action-form" in control


def test_monitor_server_renders_live_steps_without_javascript(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf)
    start(client, csrf)

    body = client.get("/monitor").get_data(as_text=True)
    assert "Start the Kochengsdex desktop" in body
    assert 'http-equiv="refresh"' in body


def test_logs_with_undecryptable_github_credential_return_payload_not_500(app, client, fake_github, monkeypatch):
    """Kredensial yang tidak dapat dibuka membuat log menjawab payload
    tidak-tersedia yang jelas, bukan HTTP 500 yang membekukan panel."""
    from cryptography.fernet import Fernet

    user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf)
    start(client, csrf)

    foreign = Fernet(Fernet.generate_key())
    with app.app_context():
        db.execute(
            "UPDATE credentials SET ciphertext = ? WHERE user_id = ? AND kind = 'github_oauth'",
            (foreign.encrypt(b"foreign-token").decode(), user_id),
        )

    # Fixture mengganti client_for_user dengan fake yang tidak pernah
    # mendekripsi; kembalikan resolusi token asli agar jalur dekripsi
    # produksi benar-benar teruji.
    from web import rdp as rdp_module
    from web.github import GitHubClient

    def real_client_for_user(uid, timeout=None):
        token, _source = rdp_module.resolve_github_token(uid)
        return GitHubClient(token, timeout=timeout or 30)

    monkeypatch.setattr("web.rdp.client_for_user", real_client_for_user)

    response = client.get("/api/logs")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["available"] is False
    assert "tidak dapat dibuka" in payload["message"]
