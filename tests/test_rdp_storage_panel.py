"""Penyimpanan persistent RDP di panel: unggah/unduh arsip oleh runner."""

from __future__ import annotations

import io
import zipfile

from conftest import login_client, make_persistent_zip, save_config

from web import rdp_storage

PASSWORD = "VeryStrongPassword1"
FULL_NAME = "alice/kochengsdex-rdp"


def _start_session(client, csrf, fake_github):
    response = client.post(
        "/api/start",
        json={"duration_minutes": 60, "persistent_enabled": True},
        headers={"X-CSRF-Token": csrf},
    )
    assert response.status_code == 202, response.get_json()
    return response.get_json()["session"], fake_github.secrets[FULL_NAME]["BOT_AGENT_TOKEN"]


def test_agent_archive_upload_download_roundtrip(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    session, token = _start_session(client, csrf, fake_github)

    payload = make_persistent_zip(
        {
            "desktop/catatan.txt": "isi desktop",
            "kochengsdex-data/bot-project/.env": "API_KEY=rahasia-bot\n",
            "kochengsdex-data/bot-project/config.js": "const key = 'rahasia';\n",
        }
    )
    uploaded = client.post(
        "/api/agent3/persistent/archive",
        data=payload,
        headers={"X-Agent-Token": token, "Content-Type": "application/zip"},
    )
    assert uploaded.status_code == 200, uploaded.get_json()
    assert uploaded.get_json()["file_count"] == 3

    downloaded = client.get("/api/agent3/persistent/archive", headers={"X-Agent-Token": token})
    assert downloaded.status_code == 200
    assert downloaded.data == payload

    with app.app_context():
        info = rdp_storage.archive_metadata(user_id)
    assert info["exists"] is True
    assert info["file_count"] == 3

    # Data sensitif tetap di panel, TIDAK pernah dikirim ke repository.
    stored_paths = set(fake_github.files.get(FULL_NAME, {}))
    assert not any(path.startswith("persistent-data/") for path in stored_paths)
    assert all(".env" not in path and "config.js" not in path for path in stored_paths)
    assert session["persistent_enabled"] is True


def test_agent_archive_rejects_zip_slip_and_bad_token(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    _session, token = _start_session(client, csrf, fake_github)

    assert client.get("/api/agent3/persistent/archive", headers={"X-Agent-Token": "salah"}).status_code == 401
    assert (
        client.post(
            "/api/agent3/persistent/archive",
            data=b"bukan-zip",
            headers={"X-Agent-Token": token, "Content-Type": "application/zip"},
        ).status_code
        == 400
    )

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("persistent-data/../evil.txt", "keluar")
    blocked = client.post(
        "/api/agent3/persistent/archive",
        data=buffer.getvalue(),
        headers={"X-Agent-Token": token, "Content-Type": "application/zip"},
    )
    assert blocked.status_code == 400
    assert "traversal" in blocked.get_json()["error"].lower()
    with app.app_context():
        assert rdp_storage.read_archive(user_id) is None


def test_archive_validation_accepts_windows_separators(app):
    """Zip yang dibuat PowerShell memakai backslash; panel menormalkannya."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("persistent-data\\desktop\\catatan.txt", "isi")
        archive.writestr("persistent-data\\kochengsdex-data\\.env", "RAHASIA=1")
    with app.app_context():
        info = rdp_storage.validate_archive(buffer.getvalue())
    assert info["file_count"] == 2
    assert info["size_bytes"] > 0


def test_agent_archive_requires_live_session(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, rdp_password=PASSWORD)
    session, token = _start_session(client, csrf, fake_github)
    with app.app_context():
        from web import db

        db.execute("UPDATE rdp_sessions SET status = 'completed' WHERE id = ?", (int(session["id"]),))

    response = client.get("/api/agent3/persistent/archive", headers={"X-Agent-Token": token})
    assert response.status_code == 401


def test_workflow_and_setup_never_commit_persistent_data():
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    setup = (root / "rdp" / "scripts" / "setup.ps1").read_text(encoding="utf-8")
    workflow = (root / "rdp" / ".github" / "workflows" / "kochengsdex-rdp.yml").read_text(encoding="utf-8")
    gitignore = (root / "rdp" / ".gitignore").read_text(encoding="utf-8")

    assert "/api/agent3/persistent/archive" in setup
    assert "git add -- $PersistentDirName" not in setup
    assert "PERSISTENT_INCLUDE_SECRETS" not in workflow
    assert "PERSISTENT_INCLUDE_SECRETS" not in setup
    assert "persistent-data/" in gitignore
    assert "backups/" in gitignore
    assert "**/.env" in gitignore
