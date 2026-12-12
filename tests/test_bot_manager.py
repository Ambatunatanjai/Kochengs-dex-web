"""Bot Manager: file manager project + Kocheng Runner agent."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest
from conftest import login_client, save_config

from web import agent_tokens, db

PASSWORD = "VeryStrongPassword1"
FULL = "alice/kochengsdex-rdp"
PROJECT = "persistent-data/kochengsdex-data/bot-project"


@pytest.fixture
def bot_store(app, tmp_path):
    root = tmp_path / "botstore"
    app.config.update(BOT_STORAGE_ROOT=str(root))
    return root


def _project_dir(bot_store, user_id):
    return bot_store / str(user_id) / "project"


def _seeded_project(bot_store, user_id):
    base = _project_dir(bot_store, user_id)
    (base / "src").mkdir(parents=True)
    (base / "main.py").write_bytes(b"print('halo bot')\n")
    (base / "src" / "helper.py").write_bytes(b"x = 1\n")


def _configure_agent(app):
    app.config.update(BOT_AGENT_BASE_URL="https://panel.contoh.test")


def test_bot_page_and_nav(app, client, fake_github, bot_store):
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    page = client.get("/bot")
    assert page.status_code == 302  # /bot mengarah ke Console

    console = client.get("/bot/console").get_data(as_text=True)
    assert "data-bot-console" in console
    assert 'data-bot-command="start"' in console
    assert 'data-bot-command="deploy"' not in console  # Deploy dihapus dari UI
    assert "data-fm-upload-input" not in console
    assert "data-bot-runtime-input" not in console

    files_page = client.get("/bot/files").get_data(as_text=True)
    assert "data-fm-upload-input" in files_page
    assert "data-bot-console" not in files_page

    config_page = client.get("/bot/config").get_data(as_text=True)
    assert "data-bot-runtime-input" in config_page
    assert "data-bot-console" not in config_page

    dashboard = client.get("/dashboard").get_data(as_text=True)
    assert "/bot" in dashboard


def test_file_manager_list_ops_download(app, client, fake_github, bot_store):
    user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    _seeded_project(bot_store, user_id)

    listing = client.get("/api/bot/files?path=").get_json()
    names = {item["name"]: item["type"] for item in listing["items"]}
    assert names == {"main.py": "file", "src": "dir"}

    sub = client.get("/api/bot/files?path=src").get_json()
    assert [i["name"] for i in sub["items"]] == ["helper.py"]

    dl = client.get("/api/bot/files/download?path=main.py")
    assert dl.status_code == 200
    assert dl.data == b"print('halo bot')\n"
    dl.close()

    folder_zip = client.get("/api/bot/files/download?path=src")
    assert folder_zip.status_code == 200
    with zipfile.ZipFile(io.BytesIO(folder_zip.data)) as zf:
        assert zf.namelist() == ["helper.py"]
        assert zf.read("helper.py") == b"x = 1\n"
    folder_zip.close()

    made = client.post(
        "/api/bot/files/action", json={"action": "mkdir", "path": "data/sub"}, headers={"X-CSRF-Token": csrf}
    )
    assert made.status_code == 200, made.get_json()
    after = client.get("/api/bot/files?path=").get_json()["items"]
    assert "data" in {i["name"] for i in after}

    renamed = client.post(
        "/api/bot/files/action",
        json={"action": "rename", "path": "main.py", "new_name": "app.py"},
        headers={"X-CSRF-Token": csrf},
    )
    assert renamed.status_code == 200, renamed.get_json()
    base = _project_dir(bot_store, user_id)
    assert (base / "app.py").is_file()
    assert not (base / "main.py").exists()

    deleted = client.post(
        "/api/bot/files/action", json={"action": "delete", "path": "src"}, headers={"X-CSRF-Token": csrf}
    )
    assert deleted.status_code == 200, deleted.get_json()
    assert not (base / "src" / "helper.py").exists()

    traversal = client.get("/api/bot/files?path=../secrets").get_json()
    assert "tidak boleh keluar" in traversal["error"]


def test_upload_and_extract_zip_with_traversal_guard(app, client, fake_github, bot_store):
    user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    fake_github.seed_repo(FULL, files={})

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("bot/index.js", "console.log('jalan')\n")
        zf.writestr("bot/package.json", '{"name":"bot"}\n')
    uploaded = client.post(
        "/api/bot/files/upload",
        data={"path": "", "files": (io.BytesIO(buffer.getvalue()), "app.zip")},
        headers={"X-CSRF-Token": csrf},
        content_type="multipart/form-data",
    )
    assert uploaded.status_code == 200, uploaded.get_json()
    base = _project_dir(bot_store, user_id)
    assert (base / "app.zip").is_file()
    # Upload File Manager tidak lagi menyentuh GitHub sama sekali.
    assert not any(p.startswith(PROJECT) for p in fake_github.files.get(FULL, {}))

    extracted = client.post("/api/bot/files/extract", json={"path": "app.zip"}, headers={"X-CSRF-Token": csrf})
    assert extracted.status_code == 200, extracted.get_json()
    assert extracted.get_json()["extracted"] == 2
    assert (base / "bot" / "index.js").read_bytes() == b"console.log('jalan')\n"
    assert (base / "app.zip").is_file()  # ZIP asli tidak dihapus

    evil = io.BytesIO()
    with zipfile.ZipFile(evil, "w") as zf:
        zf.writestr("../evil.txt", "jahat")
    (base / "evil.zip").write_bytes(evil.getvalue())
    blocked = client.post("/api/bot/files/extract", json={"path": "evil.zip"}, headers={"X-CSRF-Token": csrf})
    assert blocked.status_code == 400
    assert not (bot_store / str(user_id) / "evil.txt").exists()
    assert not (base / "evil.txt").exists()


def test_file_manager_isolated_per_user(app, client, fake_github, bot_store):
    _uid_a, csrf_a = login_client(app, client)
    save_config(client, csrf=csrf_a, rdp_password=PASSWORD)
    _seeded_project(bot_store, _uid_a)

    other = app.test_client()
    _uid_b, csrf_b = login_client(app, other, login="bob", github_id=2)
    save_config(other, csrf=csrf_b, rdp_password=PASSWORD)
    bob_listing = other.get("/api/bot/files?path=").get_json()
    assert bob_listing["items"] == []
    bob_dl = other.get("/api/bot/files/download?path=main.py")
    assert bob_dl.status_code == 400


def test_legacy_project_migrates_from_github_once(app, client, fake_github, bot_store):
    """Project lama di repo GitHub dimigrasi satu kali ke storage lokal."""
    user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    fake_github.seed_repo(FULL, files={f"{PROJECT}/konfigurasi/.env": "TOKEN=rahasia-uji\n"})

    listing = client.get("/api/bot/files?path=").get_json()
    assert listing["items"]
    migrated = _project_dir(bot_store, user_id) / "konfigurasi" / ".env"
    assert migrated.is_file()
    assert migrated.read_text(encoding="utf-8") == "TOKEN=rahasia-uji\n"


def test_agent_token_command_flow_and_status(app, client, fake_github, bot_store):
    _configure_agent(app)
    user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)

    started = client.post("/api/start", json={"duration_minutes": 60}, headers={"X-CSRF-Token": csrf})
    assert started.status_code == 202, started.get_json()
    session = started.get_json()["session"]
    secrets = fake_github.secrets[FULL]
    token = secrets["BOT_AGENT_TOKEN"]
    assert secrets["BOT_AGENT_URL"] == "https://panel.contoh.test"

    # Token custom palsu ditolak.
    bad = client.post("/api/agent3/register", json={}, headers={"X-Agent-Token": "salah-total"})
    assert bad.status_code == 401

    reg = client.post(
        "/api/agent3/register",
        json={"hostname": "runner-1", "run_id": "999", "agent_version": "1.0.0"},
        headers={"X-Agent-Token": token},
    )
    assert reg.status_code == 200, reg.get_json()

    # Deploy transfer: manifest + file dari storage lokal panel, terikat token sesi ini.
    base = _project_dir(bot_store, user_id)
    (base / "agent.py").parent.mkdir(parents=True, exist_ok=True)
    payload_bytes = b"print('dari panel lokal')\n"
    (base / "agent.py").write_bytes(payload_bytes)
    manifest = client.get("/api/agent3/project/manifest", headers={"X-Agent-Token": token}).get_json()
    entry = next(f for f in manifest["files"] if f["path"] == "agent.py")
    assert entry["sha256"] == hashlib.sha256(payload_bytes).hexdigest()
    downloaded = client.get("/api/agent3/project/file?path=agent.py", headers={"X-Agent-Token": token})
    assert downloaded.data == payload_bytes
    assert client.get("/api/agent3/project/manifest", headers={"X-Agent-Token": "salah"}).status_code == 401

    archive = client.get("/api/agent3/project/archive", headers={"X-Agent-Token": token})
    assert archive.status_code == 200
    with zipfile.ZipFile(io.BytesIO(archive.data)) as zf:
        assert zf.read("agent.py") == payload_bytes

    queued = client.post("/api/bot/command", json={"type": "start"}, headers={"X-CSRF-Token": csrf})
    assert queued.status_code == 202, queued.get_json()
    command_id = queued.get_json()["command_id"]

    benched = client.post("/api/bot/command", json={"type": "start"}, headers={"X-CSRF-Token": csrf})
    assert benched.get_json()["command_id"] == command_id  # tidak ada duplikat

    poll = client.get("/api/agent3/poll", headers={"X-Agent-Token": token}).get_json()
    assert poll["commands"] == [{"id": command_id, "type": "start"}]

    _pid_hint = session  # konteks sesi aktif untuk assertions berikut
    events = client.post(
        "/api/agent3/events",
        json={
            "logs": [
                {"ts": "2026-12-11T13:00:00+00:00", "stream": "system", "line": "Bot is running (pid 42)."},
                {"ts": "2026-12-11T13:00:01+00:00", "stream": "stdout", "line": "halo dari bot"},
            ],
            "status": {"bot_status": "running", "pid": 42, "started_at": "2026-12-11T13:00:00+00:00", "mem_mb": 55.5},
        },
        headers={"X-Agent-Token": token},
    )
    assert events.status_code == 200

    status = client.get("/api/bot/status").get_json()
    assert status["bot"]["status"] == "running"
    assert status["bot"]["pid"] == 42
    assert status["agent"]["online"] is True

    logs = client.get("/api/bot/logs").get_json()["lines"]
    assert [line["line"] for line in logs] == ["Bot is running (pid 42).", "halo dari bot"]

    done = client.post(
        "/api/agent3/result",
        json={"command_id": command_id, "ok": True, "status": {"bot_status": "running", "pid": 42}},
        headers={"X-Agent-Token": token},
    )
    assert done.status_code == 200
    with app.app_context():
        row = db.query_one("SELECT status FROM bot_commands WHERE id = ?", (command_id,))
        assert row["status"] == "completed"


def test_agent_state_labels_are_honest(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    status = client.get("/api/bot/status").get_json()
    assert status["agent"]["state"] == "not_installed"
    assert "belum terpasang" in status["agent"]["state_label"]
    assert status["agent"]["online"] is False


def test_bot_command_requires_active_session(app, client, fake_github):
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    denied = client.post("/api/bot/command", json={"type": "start"}, headers={"X-CSRF-Token": csrf})
    assert denied.status_code == 400
    assert "RDP belum aktif" in denied.get_json()["error"]


def _start_session_and_agent(app, client, fake_github, csrf):
    started = client.post("/api/start", json={"duration_minutes": 60}, headers={"X-CSRF-Token": csrf})
    assert started.status_code == 202, started.get_json()
    session = started.get_json()["session"]
    token = fake_github.secrets[FULL]["BOT_AGENT_TOKEN"]
    reg = client.post(
        "/api/agent3/register",
        json={"hostname": "runner-1", "run_id": "999", "agent_version": "1.4.0", "instance_id": "inst-uji-1234"},
        headers={"X-Agent-Token": token},
    )
    assert reg.status_code == 200, reg.get_json()
    return session, token


def test_stale_pending_command_from_ended_session_is_reaped(app, client, fake_github, bot_store):
    """Command pending sesi lama tidak boleh mengunci UI selamanya.

    Regresi produksi: command pending/delivered dari sesi RDP yang sudah
    berakhir membuat frontend menampilkan PREPARING permanen dan semua
    tombol mati. Payload status harus menandainya failed (reaper) dan
    controls.preparing kembali False dengan alasan RDP yang jelas.
    """
    _configure_agent(app)
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    session, _token = _start_session_and_agent(app, client, fake_github, csrf)

    queued = client.post("/api/bot/command", json={"type": "start"}, headers={"X-CSRF-Token": csrf})
    assert queued.status_code == 202, queued.get_json()
    command_id = queued.get_json()["command_id"]

    # Sesi berakhir (kedaluwarsa) sebelum Runner mengambil perintah.
    with app.app_context():
        db.execute(
            "UPDATE rdp_sessions SET status = 'expired', phase = 'expired', expires_at = '2020-01-01T00:00:00+00:00' WHERE id = ?",
            (int(session["id"]),),
        )

    status = client.get("/api/bot/status").get_json()
    assert status["session"]["active"] is False
    assert status["rdp"]["state"] == "expired"
    assert status["controls"]["preparing"] is False
    assert status["controls"]["start"]["enabled"] is False
    assert "kedaluwarsa" in status["controls"]["start"]["reason"].lower()
    with app.app_context():
        row = db.query_one("SELECT status, error FROM bot_commands WHERE id = ?", (command_id,))
        assert row["status"] == "failed"
        assert "tidak aktif" in row["error"]


def test_controls_follow_runner_and_bot_state(app, client, fake_github, bot_store):
    _configure_agent(app)
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    _session, token = _start_session_and_agent(app, client, fake_github, csrf)

    # Runner online + bot belum jalan: Start aktif, Stop/Restart tidak.
    status = client.get("/api/bot/status").get_json()
    assert status["agent"]["online"] is True
    assert status["agent"]["instance_id"] == "inst-uji-1234"[:12]
    assert status["controls"]["preparing"] is False
    assert status["controls"]["start"]["enabled"] is True
    assert status["controls"]["stop"]["enabled"] is False
    assert status["controls"]["restart"]["enabled"] is False

    queued = client.post("/api/bot/command", json={"type": "start"}, headers={"X-CSRF-Token": csrf})
    assert queued.status_code == 202, queued.get_json()
    command_id = queued.get_json()["command_id"]
    status = client.get("/api/bot/status").get_json()
    assert status["controls"]["preparing"] is True

    poll = client.get("/api/agent3/poll", headers={"X-Agent-Token": token}).get_json()
    assert poll["commands"] == [{"id": command_id, "type": "start"}]
    done = client.post(
        "/api/agent3/result",
        json={"command_id": command_id, "ok": True, "status": {"bot_status": "running", "pid": 4242}},
        headers={"X-Agent-Token": token},
    )
    assert done.status_code == 200

    # Bot terverifikasi berjalan: Start dicegah backend, Stop/Restart aktif.
    status = client.get("/api/bot/status").get_json()
    assert status["bot"]["status"] == "running"
    assert status["controls"]["start"]["enabled"] is False
    assert "sudah berjalan" in status["controls"]["start"]["reason"].lower()
    assert status["controls"]["stop"]["enabled"] is True
    assert status["controls"]["restart"]["enabled"] is True

    duplicate = client.post("/api/bot/command", json={"type": "start"}, headers={"X-CSRF-Token": csrf})
    assert duplicate.status_code == 409, duplicate.get_json()
    assert "sudah berjalan" in duplicate.get_json()["error"].lower()


def test_agent_auth_rejects_terminal_session(app, client, fake_github, bot_store):
    _configure_agent(app)
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    session, token = _start_session_and_agent(app, client, fake_github, csrf)
    with app.app_context():
        db.execute(
            "UPDATE rdp_sessions SET status = 'completed', phase = 'finished' WHERE id = ?", (int(session["id"]),)
        )
    reg = client.post("/api/agent3/register", json={}, headers={"X-Agent-Token": token})
    assert reg.status_code == 401


def test_bot_logs_filter_by_session(app, client, fake_github, bot_store):
    _configure_agent(app)
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    session, token = _start_session_and_agent(app, client, fake_github, csrf)
    posted = client.post(
        "/api/agent3/events",
        json={"logs": [{"stream": "system", "line": "halo sesi ini"}], "status": {"bot_status": "offline"}},
        headers={"X-Agent-Token": token},
    )
    assert posted.status_code == 200
    current = client.get(f"/api/bot/logs?session_id={int(session['id'])}").get_json()
    assert [line["line"] for line in current["lines"]] == ["halo sesi ini"]
    assert current["lines"][0]["session_id"] == int(session["id"])
    other = client.get("/api/bot/logs?session_id=999999").get_json()
    assert other["lines"] == []


def test_runner_instance_id_stable_and_stream_timeout(tmp_path):
    import sys
    import time

    agent_path = Path(__file__).resolve().parent.parent / "rdp" / "agent" / "koch-runner.py"
    module = SourceFileLoader("koch_runner", str(agent_path)).load_module()

    def _make(config_dir):
        return module.KochRunner(
            {
                "panel_url": "https://panel.contoh.test",
                "token": "uji",
                "config_dir": str(config_dir),
                "project_dir": str(tmp_path / "proj"),
            }
        )

    first = _make(tmp_path / "cfg")
    second = _make(tmp_path / "cfg")
    assert first.instance_id == second.instance_id and len(first.instance_id) >= 8
    assert _make(tmp_path / "cfg-lain").instance_id != first.instance_id

    # Proses tanpa output sama sekali tetap di-kill saat deadline tercapai.
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        first._run_stream([sys.executable, "-c", "import time; time.sleep(30)"], tmp_path, timeout=2)
    assert time.monotonic() - started < 15


def test_bot_config_validation(app, client, fake_github):
    user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    ok = client.post(
        "/api/bot/config",
        json={"runtime": "python", "entry_point": "bot/main.py", "auto_start": True},
        headers={"X-CSRF-Token": csrf},
    )
    assert ok.status_code == 200, ok.get_json()
    assert ok.get_json()["entry_point"] == "bot/main.py"
    assert ok.get_json()["auto_start"] is True

    bad = client.post("/api/bot/config", json={"runtime": "ruby"}, headers={"X-CSRF-Token": csrf})
    assert bad.status_code == 400
    trav = client.post("/api/bot/config", json={"entry_point": "../jahat.py"}, headers={"X-CSRF-Token": csrf})
    assert trav.status_code == 400
    with app.app_context():
        assert agent_tokens.token_for_session(999999) is None


def test_agent_detect_entry(tmp_path):
    agent_path = Path(__file__).resolve().parent.parent / "rdp" / "agent" / "koch-runner.py"
    module = SourceFileLoader("koch_runner", str(agent_path)).load_module()

    node_dir = tmp_path / "nodeapp"
    node_dir.mkdir()
    (node_dir / "package.json").write_text(json.dumps({"main": "server.js"}), encoding="utf-8")
    (node_dir / "server.js").write_text("", encoding="utf-8")
    runtime, entry = module.detect_entry(node_dir, "auto", None)
    assert runtime == "node" and entry.name == "server.js"

    py_dir = tmp_path / "pyapp"
    py_dir.mkdir()
    (py_dir / "main.py").write_text("", encoding="utf-8")
    runtime, entry = module.detect_entry(py_dir, "auto", None)
    assert runtime == "python" and entry.name == "main.py"

    runtime, entry = module.detect_entry(py_dir, "python", "custom.py")
    assert runtime == "python" and entry is None

    # Node: package manager dari lockfile + scripts.start + hash manifest.
    node_dir.joinpath("package.json").write_text(
        json.dumps({"main": "server.js", "scripts": {"start": "node server.js"}}), encoding="utf-8"
    )
    assert module.package_start_script(node_dir) == "node server.js"
    assert module.detect_package_manager(node_dir) == ("npm", None)
    (node_dir / "pnpm-lock.yaml").write_text("lockfileVersion: 9\n", encoding="utf-8")
    assert module.detect_package_manager(node_dir) == ("pnpm", "pnpm-lock.yaml")
    hash_before = module.deps_manifest_hash(node_dir, "node")
    (node_dir / "pnpm-lock.yaml").write_text("lockfileVersion: 10\n", encoding="utf-8")
    assert module.deps_manifest_hash(node_dir, "node") != hash_before
