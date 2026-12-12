"""Bot Manager: file manager project + Kocheng Runner agent."""

from __future__ import annotations

import hashlib
import io
import json
import time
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
    # Ekstraksi kini selalu mengganti workspace: isi project = isi ZIP,
    # file ZIP itu sendiri tidak ikut tertinggal di workspace baru.
    assert not (base / "app.zip").exists()

    evil = io.BytesIO()
    with zipfile.ZipFile(evil, "w") as zf:
        zf.writestr("../evil.txt", "jahat")
    (base / "evil.zip").write_bytes(evil.getvalue())
    blocked = client.post("/api/bot/files/extract", json={"path": "evil.zip"}, headers={"X-CSRF-Token": csrf})
    assert blocked.status_code == 400
    assert not (bot_store / str(user_id) / "evil.txt").exists()
    assert not (base / "evil.txt").exists()


def test_file_manager_delete_all_replace_and_isolation(app, client, fake_github, bot_store):
    user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    other = app.test_client()
    other_id, other_csrf = login_client(app, other, login="bob", github_id=2)
    save_config(other, csrf=other_csrf, rdp_password=PASSWORD)
    other_base = _project_dir(bot_store, other_id)
    other_base.mkdir(parents=True, exist_ok=True)
    (other_base / "milik-bob.txt").write_text("jangan tersentuh\n", encoding="utf-8")

    base = _project_dir(bot_store, user_id)
    (base / "sub").mkdir(parents=True, exist_ok=True)
    (base / "lama.txt").write_text("lama\n", encoding="utf-8")
    (base / ".tersembunyi").write_text("hidden\n", encoding="utf-8")
    (base / "sub" / "dalam.txt").write_text("dalam\n", encoding="utf-8")

    # Upload selalu mengganti project (tanpa setting): nama sama dengan
    # isi berbeda kini diterima sebagai isi project baru yang utuh.
    conflict = client.post(
        "/api/bot/files/upload",
        data={"path": "", "files": (io.BytesIO(b"berbeda\n"), "lama.txt")},
        headers={"X-CSRF-Token": csrf},
        content_type="multipart/form-data",
    )
    assert conflict.status_code == 200, conflict.get_json()
    assert (base / "lama.txt").read_bytes() == b"berbeda\n"
    assert not (base / "sub").exists()  # folder lama ikut terganti

    # Upload replace: project lama bersih, hanya file baru yang tersisa.
    replaced = client.post(
        "/api/bot/files/upload",
        data={
            "path": "",
            "replace_project": "1",
            "files": (io.BytesIO(b"console.log('baru')\n"), "index.js"),
        },
        headers={"X-CSRF-Token": csrf},
        content_type="multipart/form-data",
    )
    assert replaced.status_code == 200, replaced.get_json()
    remaining = sorted(p.name for p in base.iterdir())
    assert remaining == ["index.js"]

    # Extract & ganti project: isi ZIP menggantikan workspace bersih.
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("app/main.py", "print('baru')\n")
    (base / "paket.zip").write_bytes(buffer.getvalue())
    extracted = client.post(
        "/api/bot/files/extract",
        json={"path": "paket.zip", "replace_project": True},
        headers={"X-CSRF-Token": csrf},
    )
    assert extracted.status_code == 200, extracted.get_json()
    assert (base / "app" / "main.py").is_file()
    assert not (base / "index.js").exists()
    assert not (base / "paket.zip").exists()  # bagian dari project lama yang diganti

    # Hapus semua: termasuk tersembunyi & bersarang; user lain utuh.
    (base / ".rahasia").write_text("x\n", encoding="utf-8")
    deleted = client.post(
        "/api/bot/files/action",
        json={"action": "delete_all", "path": ""},
        headers={"X-CSRF-Token": csrf},
    )
    assert deleted.status_code == 200, deleted.get_json()
    payload = deleted.get_json()
    assert payload["deleted_files"] >= 2 and payload["deleted_dirs"] >= 1
    assert list(base.iterdir()) == []
    assert (other_base / "milik-bob.txt").read_text(encoding="utf-8") == "jangan tersentuh\n"

    listing = client.get("/api/bot/files?path=").get_json()
    assert listing["items"] == []


def test_big_zip_size_is_exact_in_listing(app, client, fake_github, bot_store):
    """Ukuran ZIP di listing harus sama dengan byte file tersimpan."""
    import os as _os

    user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("besar.bin", _os.urandom(2_600_000))
    payload = buffer.getvalue()
    uploaded = client.post(
        "/api/bot/files/upload",
        data={"path": "", "files": (io.BytesIO(payload), "besar.zip")},
        headers={"X-CSRF-Token": csrf},
        content_type="multipart/form-data",
    )
    assert uploaded.status_code == 200, uploaded.get_json()
    listing = client.get("/api/bot/files?path=").get_json()
    entry = next(i for i in listing["items"] if i["name"] == "besar.zip")
    assert entry["size_bytes"] == len(payload)
    on_disk = (_project_dir(bot_store, user_id) / "besar.zip").stat().st_size
    assert on_disk == len(payload)


def test_replace_clears_stale_entry_point(app, client, fake_github, bot_store):
    """Entry point project lama tidak boleh bertahan setelah replace."""
    user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    saved = client.post(
        "/api/bot/config",
        json={"runtime": "python", "entry_point": "lama.py"},
        headers={"X-CSRF-Token": csrf},
    )
    assert saved.status_code == 200, saved.get_json()
    uploaded = client.post(
        "/api/bot/files/upload",
        data={"path": "", "files": (io.BytesIO(b"print('baru')\n"), "app.py")},
        headers={"X-CSRF-Token": csrf},
        content_type="multipart/form-data",
    )
    assert uploaded.status_code == 200, uploaded.get_json()
    status = client.get("/api/bot/status").get_json()
    assert status["entry_point"] is None
    assert status["detected_runtime"] == "python"


def test_auto_runtime_version_detection_from_upload(app, client, fake_github, bot_store):
    """Upload lewat File Manager mendeteksi versi runtime dari project."""
    user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    # Jenis runtime dipilih saat pembuatan project (wizard): Python.
    saved = client.post(
        "/api/bot/config",
        json={"runtime": "python", "project_name": "py-bot"},
        headers={"X-CSRF-Token": csrf},
    )
    assert saved.status_code == 200, saved.get_json()
    uploaded = client.post(
        "/api/bot/files/upload",
        data={
            "path": "",
            "files": (io.BytesIO(b"aiogram==2.25.1\nrequests==2.31.0\n"), "requirements.txt"),
        },
        headers={"X-CSRF-Token": csrf},
        content_type="multipart/form-data",
    )
    assert uploaded.status_code == 200, uploaded.get_json()
    assert "Python 3.11" in uploaded.get_json()["message"]
    status = client.get("/api/bot/status").get_json()
    assert status["python_version"] == "3.11"  # aiogram 2.x → cp311 wheel

    # Pilihan manual tidak ditimpa deteksi upload berikutnya.
    manual = client.post(
        "/api/bot/config",
        json={"python_version": "3.13"},
        headers={"X-CSRF-Token": csrf},
    )
    assert manual.status_code == 200, manual.get_json()
    again = client.post(
        "/api/bot/files/upload",
        data={
            "path": "",
            "files": (io.BytesIO(b"flask==3.0.0\n"), "requirements.txt"),
        },
        headers={"X-CSRF-Token": csrf},
        content_type="multipart/form-data",
    )
    assert again.status_code == 200, again.get_json()
    assert client.get("/api/bot/status").get_json()["python_version"] == "3.13"

    # Kembali ke Otomatis = deteksi ulang dari isi terbaru (flask → 3.12).
    redetected = client.post(
        "/api/bot/config",
        json={"python_version": "auto"},
        headers={"X-CSRF-Token": csrf},
    )
    assert redetected.status_code == 200, redetected.get_json()
    assert redetected.get_json()["python_version"] == "3.12"


def test_multiple_projects_coexist_with_independent_runtime_locks(app, client, fake_github, bot_store):
    """Regresi bug kritis: membuat project Node setelah Python TIDAK boleh
    ditolak validasi lock project lama — kunci berlaku per project."""
    _uid, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)

    py_created = client.post(
        "/api/bot/config",
        json={"create_project": True, "runtime": "python", "project_name": "py-proj"},
        headers={"X-CSRF-Token": csrf},
    )
    assert py_created.status_code == 200, py_created.get_json()
    uploaded = client.post(
        "/api/bot/files/upload",
        data={"path": "", "files": (io.BytesIO(b"aiogram==2.25.1\n"), "requirements.txt")},
        headers={"X-CSRF-Token": csrf},
        content_type="multipart/form-data",
    )
    assert uploaded.status_code == 200, uploaded.get_json()
    py_id = py_created.get_json()["bot"]["project_id"]
    assert client.get("/api/bot/status").get_json()["python_version"] == "3.11"

    node_created = client.post(
        "/api/bot/config",
        json={"create_project": True, "runtime": "node", "project_name": "node-proj"},
        headers={"X-CSRF-Token": csrf},
    )
    assert node_created.status_code == 200, node_created.get_json()
    node_id = node_created.get_json()["bot"]["project_id"]
    assert node_id != py_id
    assert node_created.get_json()["runtime"] == "node"
    # File project Python tidak ikut ke project Node baru.
    listing = client.get("/api/bot/files?path=").get_json()
    assert listing["items"] == []

    # Kunci tetap menolak penggantian runtime project yang AKTIF.
    relock = client.post(
        "/api/bot/config",
        json={"runtime": "python"},
        headers={"X-CSRF-Token": csrf},
    )
    assert relock.status_code == 400

    projects = client.get("/api/bot/projects").get_json()["projects"]
    by_id = {p["id"]: p for p in projects}
    assert by_id[py_id]["runtime"] == "python" and by_id[py_id]["python_version"] == "3.11"
    assert by_id[node_id]["runtime"] == "node"

    switched = client.post(
        "/api/bot/projects/switch",
        json={"project_id": py_id},
        headers={"X-CSRF-Token": csrf},
    )
    assert switched.status_code == 200, switched.get_json()
    status = client.get("/api/bot/status").get_json()
    assert status["runtime"] == "python" and status["python_version"] == "3.11"
    back = client.get("/api/bot/files?path=").get_json()
    assert [i["name"] for i in back["items"]] == ["requirements.txt"]


def test_project_limit_delete_and_single_active_rules(app, client, fake_github, bot_store):
    _uid, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)

    def create(name, runtime):
        return client.post(
            "/api/bot/config",
            json={"create_project": True, "runtime": runtime, "project_name": name},
            headers={"X-CSRF-Token": csrf},
        )

    first = create("satu", "python")
    assert first.status_code == 200, first.get_json()
    py_id = first.get_json()["bot"]["project_id"]
    second = create("dua", "node")
    assert second.status_code == 200, second.get_json()
    node_id = second.get_json()["bot"]["project_id"]
    third = create("tiga", "python")
    assert third.status_code == 400  # batas 2/2 di backend

    # Tandai bot berjalan: hapus project aktif dan ganti project ditolak.
    with app.app_context():
        db.execute("UPDATE bot_configs SET bot_status = 'running' WHERE user_id = ?", (_uid,))
    blocked_delete = client.post(
        "/api/bot/projects/delete", json={"project_id": node_id}, headers={"X-CSRF-Token": csrf}
    )
    assert blocked_delete.status_code == 400
    blocked_switch = client.post(
        "/api/bot/projects/switch", json={"project_id": py_id}, headers={"X-CSRF-Token": csrf}
    )
    assert blocked_switch.status_code == 400

    with app.app_context():
        db.execute("UPDATE bot_configs SET bot_status = 'offline' WHERE user_id = ?", (_uid,))
    deleted = client.post(
        "/api/bot/projects/delete", json={"project_id": node_id}, headers={"X-CSRF-Token": csrf}
    )
    assert deleted.status_code == 200, deleted.get_json()
    projects = client.get("/api/bot/projects").get_json()["projects"]
    assert [p["id"] for p in projects] == [py_id]
    # Slot bebas lagi: project ketiga kini berhasil dibuat.
    assert create("tiga", "node").status_code == 200


def test_version_fields_relevant_only_and_detection_indicator(app, client, fake_github, bot_store):
    user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    created = client.post(
        "/api/bot/config",
        json={"create_project": True, "runtime": "python", "project_name": "py-only"},
        headers={"X-CSRF-Token": csrf},
    )
    assert created.status_code == 200, created.get_json()
    # Mengirim versi Node pada project Python tidak boleh tersimpan.
    saved = client.post(
        "/api/bot/config",
        json={"runtime": "python", "node_version": 22, "python_version": "3.12"},
        headers={"X-CSRF-Token": csrf},
    )
    assert saved.status_code == 200, saved.get_json()
    assert saved.get_json()["bot"]["node_version"] is None
    assert saved.get_json()["bot"]["project_id"] == created.get_json()["bot"]["project_id"]
    page = client.get("/bot/config")
    assert page.status_code == 200
    assert b"disabled" in page.data  # dropdown Node nonaktif untuk project Python

    # Indikator deteksi berasal dari backend (bukan tebakan frontend).
    client.post(
        "/api/bot/files/upload",
        data={"path": "", "files": (io.BytesIO(b"aiogram==2.25.1\n"), "requirements.txt")},
        headers={"X-CSRF-Token": csrf},
        content_type="multipart/form-data",
    )
    # Versi manual 3.12 tidak ditimpa deteksi; indikator tetap manual.
    det = client.get("/api/bot/status").get_json()["runtime_detection"]
    assert det["state"] == "manual"
    # Kembali Otomatis → deteksi ulang dari requirements (aiogram 2.x → 3.11).
    auto = client.post(
        "/api/bot/config", json={"python_version": "auto"}, headers={"X-CSRF-Token": csrf}
    )
    assert auto.status_code == 200, auto.get_json()
    assert auto.get_json()["python_version"] == "3.11"
    det2 = client.get("/api/bot/status").get_json()["runtime_detection"]
    assert det2["state"] == "detected" and "requirements.txt" in det2["text"] and "3.11" in det2["text"]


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


def _deps_installing_events(client, token, done=5, total=10, status="installing"):
    payload = {
        "runtime": "node",
        "status": status,
        "done_packages": done,
        "total_packages": total,
        "percent": 50,
        "current_package": "uuid",
        "elapsed_s": 42,
        "eta_s": 42,
        "exit_code": None,
        "error": None,
    }
    line = "[DEPS-PROGRESS] " + json.dumps(payload)
    resp = client.post(
        "/api/agent3/events",
        json={"logs": [{"ts": "2026-12-11T13:00:00+00:00", "stream": "system", "line": line}], "status": {}},
        headers={"X-Agent-Token": token},
    )
    assert resp.status_code == 200, resp.get_json()
    return payload


def test_console_input_queued_to_agent_and_node_version_saved(app, client, fake_github, bot_store):
    _configure_agent(app)
    _uid, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    started = client.post("/api/start", json={"duration_minutes": 60}, headers={"X-CSRF-Token": csrf})
    assert started.status_code == 202, started.get_json()
    token = fake_github.secrets[FULL]["BOT_AGENT_TOKEN"]
    reg = client.post(
        "/api/agent3/register",
        json={"hostname": "runner-1", "run_id": "999", "agent_version": "1.8.0"},
        headers={"X-Agent-Token": token},
    )
    assert reg.status_code == 200, reg.get_json()

    # Bot belum berjalan: input ditolak dengan jelas.
    refused = client.post("/api/bot/console-input", json={"text": "628123456789"}, headers={"X-CSRF-Token": csrf})
    assert refused.status_code == 400

    events = client.post(
        "/api/agent3/events",
        json={"logs": [], "status": {"bot_status": "running", "pid": 42, "mem_mb": 10.0, "cpu_percent": 3.5, "mem_percent": 41.0}},
        headers={"X-Agent-Token": token},
    )
    assert events.status_code == 200
    status = client.get("/api/bot/status").get_json()
    assert status["bot"]["cpu_percent"] == 3.5 and status["bot"]["mem_percent"] == 41.0

    too_long = client.post("/api/bot/console-input", json={"text": "x" * 1001}, headers={"X-CSRF-Token": csrf})
    assert too_long.status_code == 400

    queued = client.post("/api/bot/console-input", json={"text": "628123456789"}, headers={"X-CSRF-Token": csrf})
    assert queued.status_code == 202, queued.get_json()

    poll = client.get("/api/agent3/poll", headers={"X-Agent-Token": token}).get_json()
    assert [i["text"] for i in poll["inputs"]] == ["628123456789"]
    poll_again = client.get("/api/agent3/poll", headers={"X-Agent-Token": token}).get_json()
    assert poll_again["inputs"] == []  # terkirim sekali, tidak duplikat

    saved = client.post(
        "/api/bot/config",
        json={"runtime": "node", "node_version": 22},
        headers={"X-CSRF-Token": csrf},
    )
    assert saved.status_code == 200, saved.get_json()
    assert saved.get_json()["bot"]["node_version"] == 22
    bad = client.post(
        "/api/bot/config",
        json={"runtime": "node", "node_version": 19},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad.status_code == 400


def test_bot_logs_initial_load_returns_latest_not_install_snapshot(app, client, fake_github, bot_store):
    """Refresh halaman (since_id=0) harus menampilkan log TERBARU, bukan
    300 baris instalasi pertama yang diikuti lompatan cursor."""
    user_id, csrf = login_client(app, client)
    with app.app_context():
        from web import db as _db

        for i in range(350):
            _db.execute(
                "INSERT INTO bot_logs (user_id, session_id, ts, stream, line, created_at) VALUES (?, NULL, NULL, 'stdout', ?, ?)",
                (user_id, f"baris-{i:04d}", _db.iso()),
            )
    first = client.get("/api/bot/logs?since_id=0&limit=300").get_json()
    lines = first["lines"]
    assert len(lines) == 300
    assert lines[0]["line"] == "baris-0050"  # terbaru, bukan snapshot awal
    assert lines[-1]["line"] == "baris-0349"
    ids = [row["id"] for row in lines]
    assert ids == sorted(ids)
    nxt = client.get(f"/api/bot/logs?since_id={first['latest_id']}&limit=300").get_json()
    assert nxt["lines"] == []


def test_deps_progress_persisted_in_status_payload(app, client, fake_github, bot_store):
    """Progres instalasi harus pulih dari status persisten, bukan hanya log sesaat."""
    _configure_agent(app)
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    _session, token = _start_session_and_agent(app, client, fake_github, csrf)
    queued = client.post("/api/bot/command", json={"type": "start"}, headers={"X-CSRF-Token": csrf})
    assert queued.status_code == 202, queued.get_json()
    poll = client.get("/api/agent3/poll", headers={"X-Agent-Token": token}).get_json()
    assert poll["commands"], "command harus ter-deliver sebelum instalasi dilaporkan"

    _deps_installing_events(client, token)
    status = client.get("/api/bot/status").get_json()
    assert status["deps"]["status"] == "installing"
    assert status["deps"]["done_packages"] == 5 and status["deps"]["total_packages"] == 10
    assert status["deps"]["percent"] == 50 and status["deps"]["current_package"] == "uuid"
    assert status["deps"]["exit_code"] is None


def test_deps_completed_not_returned_as_active_indicator(app, client, fake_github, bot_store):
    """Setelah instalasi selesai, payload status tidak lagi membawa
    indikator aktif — refresh tidak akan memunculkannya kembali."""
    _configure_agent(app)
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    _session, token = _start_session_and_agent(app, client, fake_github, csrf)
    client.post("/api/bot/command", json={"type": "start"}, headers={"X-CSRF-Token": csrf})
    client.get("/api/agent3/poll", headers={"X-Agent-Token": token})
    _deps_installing_events(client, token)
    assert client.get("/api/bot/status").get_json()["deps"]["status"] == "installing"
    _deps_installing_events(client, token, done=10, total=10, status="success")
    status = client.get("/api/bot/status").get_json()
    assert status["deps"] is None


def test_runtime_locked_after_first_choice(app, client, fake_github, bot_store):
    _uid, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    first = client.post("/api/bot/config", json={"runtime": "python"}, headers={"X-CSRF-Token": csrf})
    assert first.status_code == 200, first.get_json()
    locked = client.post("/api/bot/config", json={"runtime": "node"}, headers={"X-CSRF-Token": csrf})
    assert locked.status_code == 400
    locked_auto = client.post("/api/bot/config", json={"runtime": "auto"}, headers={"X-CSRF-Token": csrf})
    assert locked_auto.status_code == 400
    still = client.post(
        "/api/bot/config",
        json={"runtime": "python", "python_version": "3.12"},
        headers={"X-CSRF-Token": csrf},
    )
    assert still.status_code == 200, still.get_json()


def test_detect_runtime_endpoint_from_zip_and_paths(app, client, fake_github, bot_store):
    _uid, csrf = login_client(app, client)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("mybot/requirements.txt", "requests==2.31.0\n")
        zf.writestr("mybot/app.py", "print('x')\n")
        zf.writestr("mybot/node_modules/dep/index.js", "module.exports={}\n")
    resp = client.post(
        "/api/bot/detect-runtime",
        data={"files": (io.BytesIO(buffer.getvalue()), "proj.zip")},
        headers={"X-CSRF-Token": csrf},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200, resp.get_json()
    assert resp.get_json()["detected"] == "python"

    node_resp = client.post(
        "/api/bot/detect-runtime",
        json={"paths": ["app/index.js", "app/package.json", "app/package-lock.json"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert node_resp.get_json()["detected"] == "node"

    ambiguous = client.post(
        "/api/bot/detect-runtime",
        json={"paths": ["package.json", "requirements.txt"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert ambiguous.get_json()["detected"] is None


def test_deps_installing_without_runner_heartbeat_becomes_interrupted(app, client, fake_github, bot_store):
    """Runner mati di tengah instalasi: panel tidak boleh 'installing' abadi."""
    from datetime import timedelta

    _configure_agent(app)
    user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    _session, token = _start_session_and_agent(app, client, fake_github, csrf)
    client.post("/api/bot/command", json={"type": "start"}, headers={"X-CSRF-Token": csrf})
    client.get("/api/agent3/poll", headers={"X-Agent-Token": token})
    _deps_installing_events(client, token)

    with app.app_context():
        db.execute(
            "UPDATE bot_agent_tokens SET last_seen_at = ? WHERE user_id = ?",
            (db.iso(db.utcnow() - timedelta(minutes=10)), user_id),
        )
    status = client.get("/api/bot/status").get_json()
    assert status["deps"]["status"] == "interrupted"
    assert status["deps"]["error"] and "Runner" in status["deps"]["error"]
    assert status["deps"]["percent"] == 50  # persen nyata terakhir, tidak pernah 100
    assert status["deps"]["current_package"] is None  # nama paket basi tidak tampil di status terminal


def test_agent_result_failure_marks_deps_interrupted(app, client, fake_github, bot_store):
    _configure_agent(app)
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    _session, token = _start_session_and_agent(app, client, fake_github, csrf)
    queued = client.post("/api/bot/command", json={"type": "start"}, headers={"X-CSRF-Token": csrf})
    command_id = queued.get_json()["command_id"]
    client.get("/api/agent3/poll", headers={"X-Agent-Token": token})
    _deps_installing_events(client, token)
    done = client.post(
        "/api/agent3/result",
        json={"command_id": command_id, "ok": False, "error": "RuntimeError: npm ci gagal dengan exit code 1."},
        headers={"X-Agent-Token": token},
    )
    assert done.status_code == 200
    status = client.get("/api/bot/status").get_json()
    assert status["deps"]["status"] == "interrupted"
    assert "npm ci gagal" in status["deps"]["error"]


def test_deps_grace_endpoint_bounded_and_requires_active_install(app, client, fake_github, bot_store):
    """Grace sesi hanya saat instalasi benar-benar aktif, maks 15 menit."""
    _configure_agent(app)
    user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    session, token = _start_session_and_agent(app, client, fake_github, csrf)
    client.post("/api/bot/command", json={"type": "start"}, headers={"X-CSRF-Token": csrf})
    client.get("/api/agent3/poll", headers={"X-Agent-Token": token})

    # Tanpa token agent: 401 (bukan CSRF browser).
    assert client.post("/api/agent3/deps/grace", json={"minutes": 5}).status_code == 401
    # Belum ada instalasi aktif: ditolak.
    assert client.post("/api/agent3/deps/grace", json={"minutes": 5}, headers={"X-Agent-Token": token}).status_code == 409
    # Menit liar: validasi.
    assert client.post("/api/agent3/deps/grace", json={"minutes": 99}, headers={"X-Agent-Token": token}).status_code == 400

    _deps_installing_events(client, token)
    with app.app_context():
        before = db.parse_iso(db.query_one("SELECT expires_at FROM rdp_sessions WHERE id = ?", (int(session["id"]),))["expires_at"])
    granted = client.post("/api/agent3/deps/grace", json={"minutes": 5}, headers={"X-Agent-Token": token})
    assert granted.status_code == 200, granted.get_json()
    assert granted.get_json()["grace_used_minutes"] == 5
    with app.app_context():
        after = db.parse_iso(db.query_one("SELECT expires_at FROM rdp_sessions WHERE id = ?", (int(session["id"]),))["expires_at"])
    assert (after - before).total_seconds() == 5 * 60

    for expected_used in (10, 15):
        resp = client.post("/api/agent3/deps/grace", json={"minutes": 5}, headers={"X-Agent-Token": token})
        assert resp.status_code == 200 and resp.get_json()["grace_used_minutes"] == expected_used
    capped = client.post("/api/agent3/deps/grace", json={"minutes": 5}, headers={"X-Agent-Token": token})
    assert capped.status_code == 409  # batas keras 15 menit per instalasi


def test_deps_grace_accepts_validating_phase(app, client, fake_github, bot_store):
    """Grace juga berlaku saat fase validating/preparing, bukan hanya installing."""
    _configure_agent(app)
    _user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    _session, token = _start_session_and_agent(app, client, fake_github, csrf)
    client.post("/api/bot/command", json={"type": "start"}, headers={"X-CSRF-Token": csrf})
    client.get("/api/agent3/poll", headers={"X-Agent-Token": token})
    _deps_installing_events(client, token, done=10, status="validating")
    granted = client.post("/api/agent3/deps/grace", json={"minutes": 5}, headers={"X-Agent-Token": token})
    assert granted.status_code == 200, granted.get_json()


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
    assert "sedang berjalan" in duplicate.get_json()["error"].lower()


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


def _load_runner_module():
    agent_path = Path(__file__).resolve().parent.parent / "rdp" / "agent" / "koch-runner.py"
    return SourceFileLoader("koch_runner_progress", str(agent_path)).load_module()


def _make_runner(module, tmp_path):
    return module.KochRunner(
        {
            "panel_url": "https://panel.contoh.test",
            "token": "uji",
            "config_dir": str(tmp_path / "cfg"),
            "project_dir": str(tmp_path / "proj"),
        }
    )


def _drain_progress(runner):
    payloads = []
    for item in runner._drain_logs():
        line = item["line"]
        if line.startswith("[DEPS-PROGRESS] "):
            payloads.append(json.loads(line[len("[DEPS-PROGRESS] ") :]))
    return payloads


def test_lockfile_totals_and_installed_counters(tmp_path):
    module = _load_runner_module()
    proj = tmp_path / "nodeproj"
    proj.mkdir()
    (proj / "package-lock.json").write_text(
        json.dumps(
            {
                "packages": {
                    "": {"dependencies": {"a": "1"}},
                    "node_modules/a": {},
                    "node_modules/@scope/b": {},
                    "node_modules/a/node_modules/c": {},
                    "node_modules/c": {},
                }
            }
        ),
        encoding="utf-8",
    )
    total, kind = module._lockfile_total_packages(proj, "node")
    assert total == 3 and kind == "package-lock.json"  # a, @scope/b, c (nested c dedup)

    (proj / "node_modules" / "@scope" / "b").mkdir(parents=True)
    (proj / "node_modules" / "a").mkdir(parents=True)
    (proj / "node_modules" / ".bin").mkdir()
    assert module._installed_package_names(proj, "node") == {"a", "@scope/b"}

    pyproj = tmp_path / "pyproj"
    pyproj.mkdir()
    (pyproj / "requirements.txt").write_text(
        "# komentar\nrequests>=2\n\nflask\n-r other.txt\n--extra-index-url https://x\n", encoding="utf-8"
    )
    total, kind = module._lockfile_total_packages(pyproj, "python")
    assert total == 2 and kind == "requirements.txt"

    site = pyproj / ".venv" / "Lib" / "site-packages"
    (site / "requests-2.32.0.dist-info").mkdir(parents=True)
    (site / "flask").mkdir()
    assert module._installed_package_names(pyproj, "python") == {"requests", "flask"}


def test_deps_progress_payload_honest_math():
    module = _load_runner_module()
    p = module.deps_progress_payload("node", 0, 30, None, 0, "installing")
    assert p["percent"] == 0 and p["eta_s"] is None  # belum ada laju terukur
    p = module.deps_progress_payload("node", 18, 30, "whatsapp-web.js", 135, "installing")
    assert p["percent"] == 60
    assert p["eta_s"] == 90  # 135/18 × sisa 12 dari laju aktual
    p = module.deps_progress_payload("node", 30, 30, "x", 100, "installing")
    assert p["percent"] == 99  # tidak pernah 100 saat masih installing
    p = module.deps_progress_payload("python", 5, None, "requests", 50, "installing")
    assert p["percent"] is None and p["eta_s"] is None  # total tak diketahui
    p = module.deps_progress_payload("node", 3, 10, "x", 30, "failed")
    assert p["percent"] == 30  # gagal tidak mengklaim selesai
    p = module.deps_progress_payload("node", 10, 10, "x", 30, "success")
    assert p["percent"] == 100 and p["eta_s"] == 0


def test_run_install_with_progress_success_and_failure(tmp_path):
    import sys

    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "package.json").write_text('{"dependencies": {"a": "1", "b": "1"}}', encoding="utf-8")
    (proj / "node_modules" / "a").mkdir(parents=True)

    create_b = "import pathlib; pathlib.Path('node_modules/b').mkdir(parents=True, exist_ok=True)"
    code = runner._run_install_with_progress([sys.executable, "-c", create_b], proj, "node")
    assert code == 0
    payloads = _drain_progress(runner)
    assert payloads, "progres harus ter-stream saat instalasi berjalan"
    assert all(not (p["percent"] == 100 and p["status"] == "installing") for p in payloads)
    # Tanpa lockfile, total TIDAK diketahui (package.json hanya dependency
    # langsung): jujur None, bukan angka palsu yang membuat done==total.
    assert payloads[0]["status"] == "installing" and payloads[0]["total_packages"] is None
    assert payloads[0]["done_packages"] == 1 and payloads[0]["percent"] is None
    assert payloads[-1]["status"] == "success" and payloads[-1]["percent"] == 100
    assert payloads[-1]["done_packages"] == 2

    runner._drain_logs()
    code = runner._run_install_with_progress([sys.executable, "-c", "raise SystemExit(3)"], proj, "node")
    assert code == 3
    failed = _drain_progress(runner)
    assert failed[-1]["status"] == "failed" and failed[-1]["percent"] != 100


def test_lockfile_total_root_level_only_and_no_lockfile_none(tmp_path):
    module = _load_runner_module()
    proj = tmp_path / "nodeproj"
    proj.mkdir()
    (proj / "package-lock.json").write_text(
        json.dumps(
            {
                "packages": {
                    "": {},
                    "node_modules/a": {},
                    "node_modules/@scope/b": {},
                    "node_modules/a/node_modules/z": {},  # nested unik: bukan top-level
                    "node_modules/a/node_modules/c": {},
                }
            }
        ),
        encoding="utf-8",
    )
    total, _kind = module._lockfile_total_packages(proj, "node")
    assert total == 2  # hanya a dan @scope/b yang sebanding dengan isi node_modules

    nolock = tmp_path / "nolock"
    nolock.mkdir()
    (nolock / "package.json").write_text('{"dependencies": {"a": "1", "b": "1"}}', encoding="utf-8")
    total2, kind2 = module._lockfile_total_packages(nolock, "node")
    assert total2 is None and kind2 is None  # persen tidak dikarang dari dependency langsung


def test_deps_progress_payload_interrupted_exit_code():
    module = _load_runner_module()
    p = module.deps_progress_payload("node", 10, 10, None, 42, "interrupted", exit_code=None, error="sesi berakhir")
    assert p["status"] == "interrupted" and p["percent"] == 99 and p["exit_code"] is None
    assert p["error"] == "sesi berakhir" and p["eta_s"] is None
    p = module.deps_progress_payload("node", 3, 10, "x", 30, "failed", exit_code=3, error="npm gagal")
    assert p["exit_code"] == 3 and p["percent"] == 30
    p = module.deps_progress_payload("node", 99, 10, "x", 30, "installing")
    assert p["done_packages"] == 10 and p["percent"] == 99  # done tidak pernah melebihi total


def test_run_install_interrupted_by_shutdown(tmp_path):
    import sys
    import threading

    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "package.json").write_text('{"dependencies": {}}', encoding="utf-8")
    script = (
        "import pathlib, time\n"
        "for i in range(40):\n"
        "    pathlib.Path(f'node_modules/slow{i}').mkdir(parents=True, exist_ok=True)\n"
        "    time.sleep(0.5)\n"
    )
    threading.Timer(1.5, runner._shutdown.set).start()
    started = time.monotonic()
    with pytest.raises(InterruptedError):
        runner._run_install_with_progress([sys.executable, "-c", script], proj, "node", timeout=60)
    assert time.monotonic() - started < 15  # tidak menunggu script 20 detik selesai
    payloads = _drain_progress(runner)
    assert payloads[-1]["status"] == "interrupted"
    assert payloads[-1]["exit_code"] is None and payloads[-1]["error"]
    assert payloads[-1]["percent"] != 100


def test_run_install_timeout_reports_failed(tmp_path):
    import sys

    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "package.json").write_text('{"dependencies": {}}', encoding="utf-8")
    with pytest.raises(TimeoutError):
        runner._run_install_with_progress(
            [sys.executable, "-c", "import time; time.sleep(30)"], proj, "node", timeout=2
        )
    payloads = _drain_progress(runner)
    assert payloads[-1]["status"] == "failed" and payloads[-1]["exit_code"] is None
    assert "timeout" in payloads[-1]["error"].lower()


def test_ensure_deps_lock_blocks_concurrent_install(tmp_path):
    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    runner.project_dir.mkdir(parents=True, exist_ok=True)
    (runner.project_dir / "package.json").write_text('{"dependencies": {"a": "1"}}', encoding="utf-8")
    assert runner._install_lock.acquire(blocking=False)
    try:
        with pytest.raises(RuntimeError, match="sudah berjalan"):
            runner.ensure_deps("node")
    finally:
        runner._install_lock.release()


def test_engines_min_node_major_and_lockfile_sync(tmp_path):
    module = _load_runner_module()
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "package.json").write_text(
        json.dumps({"engines": {"node": ">=22.0.0"}, "dependencies": {"a": "^1.0.0"}, "devDependencies": {"b": "~2.0.0"}}),
        encoding="utf-8",
    )
    assert module.engines_min_node_major(proj) == 22
    (proj / "package-lock.json").write_text(
        json.dumps({"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "^1.0.0"}, "devDependencies": {"b": "~2.0.0"}}}}),
        encoding="utf-8",
    )
    assert module.lockfile_in_sync(proj) is True
    (proj / "package-lock.json").write_text(
        json.dumps({"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "^2.0.0"}}}}),
        encoding="utf-8",
    )
    assert module.lockfile_in_sync(proj) is False
    assert module.lockfile_in_sync(tmp_path) is None  # tak ada manifest: tak dinilai


def test_summarize_install_failure_surfaces_first_fatal():
    module = _load_runner_module()
    lines = [
        "npm warn deprecated uuid@3.4.0: debug",
        "npm error code 1",
        "npm error path C:\\proj\\node_modules\\@tensorflow\\tfjs-node",
        "npm error command failed",
        "npm error command C:\\Windows\\system32\\cmd.exe /d /s /c node scripts/install.js",
        "npm error node-pre-gyp ERR! install response status 404 Not Found on https://example.invalid/x.zip",
        "npm error node-pre-gyp WARN Pre-built binaries not installable for @tensorflow/tfjs-node@4.22.0 and node@22.23.5",
        "npm error gyp ERR! stack Error: Could not find any Visual Studio installation to use",
    ]
    text = module.summarize_install_failure(lines)
    assert "tfjs-node" in text and "code 1" in text
    assert "404" in text


def test_packages_with_install_scripts_includes_nested_deduped(tmp_path):
    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {},
                    "node_modules/a": {"hasInstallScript": True},
                    "node_modules/a/node_modules/nested-native": {"hasInstallScript": True},
                    "node_modules/b/node_modules/nested-native": {"hasInstallScript": True},
                    "node_modules/plain": {},
                },
            }
        ),
        encoding="utf-8",
    )
    # Paket harus benar-benar terinstal di disk (npm ci melewati paket
    # platform lain / yang tidak terinstal).
    for rel in ("node_modules/a", "node_modules/a/node_modules/nested-native"):
        pkg_dir = proj.joinpath(*rel.split("/"))
        pkg_dir.mkdir(parents=True, exist_ok=True)
        (pkg_dir / "package.json").write_text("{}", encoding="utf-8")
    assert runner._packages_with_install_scripts(proj) == ["a", "nested-native"]


def test_packages_with_install_scripts_skips_other_platform(tmp_path):
    """Varian binary platform lain (kelas @ffmpeg-installer/linux-arm64
    pada Windows) tidak boleh di-rebuild manual di platform aktif."""
    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    proj = tmp_path / "proj"
    proj.mkdir()
    host_os, host_arch = module._host_platform_arch()
    other_os = "linux" if host_os == "win32" else "win32"
    for name in ("here-pkg", "alien-pkg", "ghost-pkg"):
        pkg_dir = proj / "node_modules" / name
        pkg_dir.mkdir(parents=True, exist_ok=True)
        (pkg_dir / "package.json").write_text("{}", encoding="utf-8")
    import shutil as _shutil

    _shutil.rmtree(proj / "node_modules" / "ghost-pkg")
    (proj / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {},
                    "node_modules/here-pkg": {
                        "hasInstallScript": True,
                        "os": [host_os],
                        "cpu": [host_arch],
                    },
                    "node_modules/alien-pkg": {
                        "hasInstallScript": True,
                        "os": [other_os],
                        "cpu": [host_arch],
                    },
                    "node_modules/ghost-pkg": {  # platform cocok, tidak terinstal
                        "hasInstallScript": True,
                        "os": [host_os],
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    assert runner._packages_with_install_scripts(proj) == ["here-pkg"]
    assert module._meta_matches_platform({"os": [other_os]}) is False
    assert module._meta_matches_platform({"os": [host_os]}) is True
    assert module._meta_matches_platform({}) is True


def test_summarize_install_failure_pip_lines():
    module = _load_runner_module()
    text = module.summarize_install_failure(
        ["Collecting foo", "ERROR: Could not find a version that satisfies foo==9.9"]
    )
    assert "ERROR: Could not find a version" in text
    text = module.summarize_install_failure(
        [
            "Building wheel for nativepkg (setup.py): finished with status 'error'",
            "error: subprocess-exited-with-error",
            "error: command 'C:\\BuildTools\\VC\\Tools\\MSVC\\cl.exe' failed with exit code 1",
        ]
    )
    assert "cl.exe" in text


def test_validate_node_deps_missing_loadable_and_degraded(tmp_path):
    import shutil

    module = _load_runner_module()
    if not shutil.which("node"):
        pytest.skip("node tidak tersedia di lingkungan test")
    runner = _make_runner(module, tmp_path)
    proj = tmp_path / "proj"
    (proj / "node_modules" / "good").mkdir(parents=True)
    (proj / "node_modules" / "good" / "package.json").write_text('{"name":"good","main":"index.js"}', encoding="utf-8")
    (proj / "node_modules" / "good" / "index.js").write_text("module.exports = 42;\n", encoding="utf-8")
    (proj / "node_modules" / "broken").mkdir(parents=True)
    (proj / "node_modules" / "broken" / "package.json").write_text('{"name":"broken","main":"index.js"}', encoding="utf-8")
    (proj / "node_modules" / "broken" / "index.js").write_text("throw new Error('binding missing');\n", encoding="utf-8")
    (proj / "package.json").write_text(
        json.dumps({"dependencies": {"good": "1", "broken": "1", "absent": "1"}}), encoding="utf-8"
    )
    node_exe = runner._select_node_executable(proj)
    error, _warnings = runner._validate_node_deps(proj, node_exe, set())
    assert error and "absent" in error  # missing selalu gagal total
    (proj / "package.json").write_text(json.dumps({"dependencies": {"good": "1", "broken": "1"}}), encoding="utf-8")
    error, _warnings = runner._validate_node_deps(proj, node_exe, set())
    assert error and "broken" in error  # load error tanpa degradasi: gagal
    error, warnings = runner._validate_node_deps(proj, node_exe, {"broken"})
    assert error is None and any("broken" in w for w in warnings)  # terdegradasi: peringatan saja


def test_validate_node_deps_esm_top_level_await_is_not_failure(tmp_path):
    """Paket ESM ber-top-level-await (kelas mupdf) valid lewat import().

    require() melempar ERR_REQUIRE_ASYNC_MODULE pada paket seperti itu;
    validator tidak boleh menyimpulkan instalasi gagal karenanya.
    """
    import shutil

    module = _load_runner_module()
    if not shutil.which("node"):
        pytest.skip("node tidak tersedia di lingkungan test")
    runner = _make_runner(module, tmp_path)
    proj = tmp_path / "proj"
    pkg = proj / "node_modules" / "async-esm"
    pkg.mkdir(parents=True)
    (pkg / "package.json").write_text(
        '{"name":"async-esm","main":"index.js","type":"module"}', encoding="utf-8"
    )
    (pkg / "index.js").write_text(
        "await Promise.resolve();\nexport default 42;\n", encoding="utf-8"
    )
    broken = proj / "node_modules" / "broken-esm"
    broken.mkdir(parents=True)
    (broken / "package.json").write_text(
        '{"name":"broken-esm","main":"index.js","type":"module"}', encoding="utf-8"
    )
    (broken / "index.js").write_text(
        "await Promise.resolve();\nthrow new Error('esm binding missing');\n",
        encoding="utf-8",
    )
    (proj / "package.json").write_text(
        json.dumps({"dependencies": {"async-esm": "1"}}), encoding="utf-8"
    )
    node_exe = runner._select_node_executable(proj)
    error, _warnings = runner._validate_node_deps(proj, node_exe, set())
    assert error is None  # ERR_REQUIRE_ASYNC_MODULE bukan kegagalan
    (proj / "package.json").write_text(
        json.dumps({"dependencies": {"async-esm": "1", "broken-esm": "1"}}),
        encoding="utf-8",
    )
    error, _warnings = runner._validate_node_deps(proj, node_exe, set())
    assert error and "broken-esm" in error  # ESM yang benar-benar gagal tetap gagal


def test_parse_env_prefixed_command_variants():
    module = _load_runner_module()
    env, rest = module.parse_env_prefixed_command("NODE_ENV=development node index.js")
    assert env == {"NODE_ENV": "development"} and rest == ["node", "index.js"]
    env, rest = module.parse_env_prefixed_command(
        "cross-env NODE_ENV=production DEBUG=1 node server.js --flag"
    )
    assert env == {"NODE_ENV": "production", "DEBUG": "1"}
    assert rest == ["node", "server.js", "--flag"]
    assert module.parse_env_prefixed_command("node index.js") is None
    assert module.parse_env_prefixed_command("npm run dev") is None


def test_windows_start_script_node_env_transformed(tmp_path):
    """'NODE_ENV=... node index.js' adalah sintaks POSIX: di Windows CMD
    bot mati 'NODE_ENV is not recognized'. Runner harus menjalankan node
    langsung dengan env yang sama dan tetap menjalankan prestart."""
    import sys as _sys

    module = _load_runner_module()
    if not _sys.platform.startswith("win"):
        pytest.skip("transformasi ini hanya untuk Windows CMD")
    runner = _make_runner(module, tmp_path)
    proj = runner.project_dir
    proj.mkdir(parents=True, exist_ok=True)
    (proj / "index.js").write_text("console.log(process.env.NODE_ENV);\n", encoding="utf-8")
    (proj / "package.json").write_text(
        json.dumps(
            {
                "name": "kocheng-like",
                "scripts": {
                    "prestart": "node scripts/ensure-deps.js",
                    "start": "NODE_ENV=development node index.js",
                },
            }
        ),
        encoding="utf-8",
    )
    runtime, cmd, base = runner.build_start_command("auto", None)
    assert runtime == "node" and base == proj
    assert cmd[0].lower().endswith("node.exe") or cmd[0].endswith("node")
    assert cmd[1].endswith("index.js")
    assert runner._start_env_overrides == {"NODE_ENV": "development"}
    assert runner._prestart_pending is True
    # End-to-end: proses sungguhan menerima NODE_ENV dan keluar bersih.
    runner.start_bot(cmd, runtime, "transform-test", cwd=base)
    assert _wait_bot_exit(runner, 0)
    runner._join_bot_readers(timeout=5.0)
    out_lines = [i["line"] for i in runner._drain_logs() if i["stream"] == "stdout"]
    assert any(line.strip() == "development" for line in out_lines)


def test_packages_with_install_scripts_skips_optional_and_nodegyp_without_compiler(tmp_path, monkeypatch):
    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    proj = tmp_path / "proj"
    proj.mkdir()
    bodies = {
        "normal-pkg": {"scripts": {"postinstall": "node setup.js"}},
        "opt-pkg": {"scripts": {"postinstall": "node setup.js"}},
        "gyp-pkg": {"scripts": {"install": "node-gyp rebuild"}},
    }
    for name, meta_pkg in bodies.items():
        pkg_dir = proj / "node_modules" / name
        pkg_dir.mkdir(parents=True)
        (pkg_dir / "package.json").write_text(json.dumps(meta_pkg), encoding="utf-8")
    (proj / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {},
                    "node_modules/normal-pkg": {"hasInstallScript": True},
                    "node_modules/opt-pkg": {"hasInstallScript": True, "optional": True},
                    "node_modules/gyp-pkg": {"hasInstallScript": True},
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(module, "_has_windows_compiler", lambda: False)
    assert runner._packages_with_install_scripts(proj) == ["normal-pkg"]


def test_native_load_hints_name_package_node_and_support(tmp_path):
    import shutil as _shutil

    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    proj = tmp_path / "proj"
    pkg = proj / "node_modules" / "@tensorflow" / "tfjs-node"
    pkg.mkdir(parents=True)
    (pkg / "package.json").write_text(
        json.dumps({"name": "@tensorflow/tfjs-node", "version": "4.22.0"}), encoding="utf-8"
    )
    node_exe = _shutil.which("node")
    hints = runner._native_load_hints(
        proj, node_exe, ["@tensorflow/tfjs-node: ERR_DLOPEN_FAILED The specified module could not be found"]
    )
    assert "@tensorflow/tfjs-node@4.22.0" in hints
    assert "Node aktif" in hints and "ABI" in hints
    assert "Node 18/20/22" in hints
    assert runner._native_load_hints(proj, node_exe, ["plain-pkg: ERR_SOMETHING random"]) == ""


def test_bot_stdin_receives_console_input(tmp_path):
    """Teks console harus sampai ke stdin proses bot yang berjalan."""
    import sys as _sys

    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    script = tmp_path / "echo_bot.py"
    script.write_text(
        "import sys\n"
        "print('ready', flush=True)\n"
        "for line in sys.stdin:\n"
        "    print('got:' + line.strip(), flush=True)\n",
        encoding="utf-8",
    )
    assert runner.write_stdin("628123456789") is False  # belum berjalan
    runner.start_bot([_sys.executable, str(script)], "python", "stdin-test", cwd=tmp_path)
    try:
        assert runner.write_stdin("628123456789") is True
        deadline = time.monotonic() + 10
        seen = ""
        while time.monotonic() < deadline and "got:628123456789" not in seen:
            time.sleep(0.1)
            seen = "\n".join(i["line"] for i in runner._drain_logs())
        assert "got:628123456789" in seen
    finally:
        runner.stop_bot()


def test_cpu_percent_from_samples_math():
    module = _load_runner_module()
    # 2 detik CPU dalam 2 detik dinding pada 4 core = 25% kapasitas.
    assert module.cpu_percent_from_samples(0, 20_000_000, 2.0, 4) == 25.0
    assert module.cpu_percent_from_samples(20_000_000, 10_000_000, 2.0, 4) is None
    assert module.coerce_node_major(22) == 22
    assert module.coerce_node_major("24") == 24
    assert module.coerce_node_major(19) is None
    assert module.coerce_node_major(None) is None


def test_select_node_prefers_chosen_major(tmp_path, monkeypatch):
    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "package.json").write_text("{}", encoding="utf-8")
    fake = [
        ((20, 11, 0), tmp_path / "tc20" / "node.exe"),
        ((22, 5, 0), tmp_path / "tc22" / "node.exe"),
        ((24, 1, 0), tmp_path / "tc24" / "node.exe"),
    ]
    monkeypatch.setattr(runner, "_toolcache_node_candidates", lambda: fake)
    runner._preferred_node_major = 22
    selected = runner._select_node_executable(proj)
    assert selected == str(tmp_path / "tc22" / "node.exe")


def _wait_bot_exit(runner, expected_code, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if runner._bot_exit_code == expected_code and runner._bot_proc is None:
            return True
        time.sleep(0.05)
    return False


def test_bot_crash_stderr_captured_in_logs_and_error(tmp_path):
    """Bot mati cepat dengan stderr: penyebab asli harus ada di log
    Console DAN di _bot_error — bukan pesan generik 'exit code 1'."""
    import sys as _sys

    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    script = tmp_path / "crash_bot.py"
    script.write_text(
        "import sys\n"
        "sys.stderr.write('TypeError: simulated startup failure\\n')\n"
        "sys.stderr.write('    at fake (bot.js:1:1)\\n')\n"
        "sys.stderr.flush()\n"
        "sys.exit(3)\n",
        encoding="utf-8",
    )
    runner.start_bot([_sys.executable, str(script)], "python", "crash-test", cwd=tmp_path)
    assert _wait_bot_exit(runner, 3)
    runner._join_bot_readers(timeout=5.0)
    items = runner._drain_logs()
    err_lines = [i["line"] for i in items if i["stream"] == "stderr"]
    assert any("simulated startup failure" in line for line in err_lines)
    assert any("bot.js:1:1" in line for line in err_lines)  # stack trace utuh
    assert runner._bot_status == "crashed"
    assert "exit code 3" in (runner._bot_error or "")
    assert "simulated startup failure" in (runner._bot_error or "")


def test_bot_clean_exit_zero_no_error(tmp_path):
    import sys as _sys

    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    script = tmp_path / "ok_bot.py"
    script.write_text("print('hello from bot', flush=True)\n", encoding="utf-8")
    runner.start_bot([_sys.executable, str(script)], "python", "ok-test", cwd=tmp_path)
    assert _wait_bot_exit(runner, 0)
    runner._join_bot_readers(timeout=5.0)
    items = runner._drain_logs()
    assert any("hello from bot" in i["line"] for i in items if i["stream"] == "stdout")
    assert runner._bot_status == "offline"
    assert runner._bot_error is None


def test_validate_node_deps_optional_missing_is_warning_not_failure(tmp_path):
    """optionalDependencies yang tidak terpasang di platform ini tidak
    boleh menggagalkan validasi (dan memicu instalasi ulang berputar)."""
    import shutil

    module = _load_runner_module()
    if not shutil.which("node"):
        pytest.skip("node tidak tersedia di lingkungan test")
    runner = _make_runner(module, tmp_path)
    proj = tmp_path / "proj"
    pkg = proj / "node_modules" / "req"
    pkg.mkdir(parents=True)
    (pkg / "package.json").write_text('{"name":"req","main":"index.js"}', encoding="utf-8")
    (pkg / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")
    (proj / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {"req": "1"},
                "optionalDependencies": {"opt-alien": "1"},
            }
        ),
        encoding="utf-8",
    )
    node_exe = runner._select_node_executable(proj)
    error, warnings = runner._validate_node_deps(proj, node_exe, set())
    assert error is None
    assert any("opt-alien" in w for w in warnings)


def test_parse_requirements_file_handles_includes_extras_markers(tmp_path):
    module = _load_runner_module()
    (tmp_path / "sub-req.txt").write_text("requests>=2.28\n", encoding="utf-8")
    req = tmp_path / "requirements.txt"
    req.write_text(
        "# komentar\n"
        "flask==3.0.0  # inline comment\n"
        "uvicorn[standard]>=0.29 ; python_version >= '3.8'\n"
        "-r sub-req.txt\n"
        "--extra-index-url https://example.invalid/simple\n"
        "\n",
        encoding="utf-8",
    )
    parsed = module.parse_requirements_file(req)
    assert [name for name, _raw in parsed] == ["flask", "uvicorn", "requests"]


def test_validate_python_deps_missing_degraded_vs_hard(tmp_path):
    import sys as _sys

    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    exe = _sys.executable
    error, warnings = runner._validate_python_deps(Path(exe), ["pip"], set())
    assert error is None and warnings == []
    error, warnings = runner._validate_python_deps(
        Path(exe), ["definitely-not-installed-koch-xyz"], set()
    )
    assert error and "definitely-not-installed-koch-xyz" in error
    # Degraded tidak mengubah package wajib menjadi opsional: tetap gagal.
    error, warnings = runner._validate_python_deps(
        Path(exe), ["definitely-not-installed-koch-xyz"], {"definitely-not-installed-koch-xyz": "build gagal"}
    )
    assert error and "definitely-not-installed-koch-xyz" in error


def test_python_ensure_two_phase_wheel_then_per_package(tmp_path):
    """Wheel-only gagal → per-package --prefer-binary; package yang build-nya
    gagal (cl.exe) menjadi degradasi terbuka, sisanya tetap sukses."""
    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    proj = runner.project_dir
    proj.mkdir(parents=True)
    (proj / "main.py").write_text("print('halo')\n", encoding="utf-8")
    (proj / "requirements.txt").write_text("goodpkg==1.0\nbadpkg==2.0\n", encoding="utf-8")
    cmds: list[list[str]] = []

    def fake_stream(cmd, cwd, timeout=900, on_proc=None, env=None):
        cmds.append([str(c) for c in cmd])
        joined = " ".join(str(c) for c in cmd)
        if "-m" in cmd and "venv" in cmd:
            scripts = proj / ".venv" / "Scripts"
            scripts.mkdir(parents=True, exist_ok=True)
            (scripts / "python.exe").write_text("", encoding="utf-8")
            return 0
        if "--only-binary=:all:" in joined:
            runner._output_tail = ["ERROR: Could not find a version that satisfies the requirement badpkg"]
            return 1
        if "badpkg" in joined:
            runner._output_tail = [
                "Building wheel for badnative (setup.py): started",
                "ERROR: Failed building wheel for badnative",
                "error: command 'C:\\BuildTools\\VC\\Tools\\MSVC\\cl.exe' failed with exit code 1",
            ]
            return 1
        return 0

    seen_degraded: dict[str, set] = {}

    def fake_validate(venv_python, dist_names, degraded):
        seen_degraded["value"] = set(degraded)
        # badpkg wajib tetapi gagal build → validasi wajib harus gagal.
        return "Dependency Python wajib gagal divalidasi di venv: badpkg", []

    runner._run_stream = fake_stream
    runner._validate_python_deps = fake_validate
    with pytest.raises(RuntimeError, match="badpkg"):
        runner.ensure_deps("python")
    joined_cmds = [" ".join(c) for c in cmds]
    assert any("--only-binary=:all:" in c for c in joined_cmds)
    assert any("--prefer-binary" in c and "badpkg" in c for c in joined_cmds)
    assert "badpkg" in seen_degraded["value"]
    payloads = _drain_progress(runner)
    final = payloads[-1]
    assert final["status"] == "failed"
    assert "badpkg" in (final["error"] or "") and "cl.exe" in (final["error"] or "")
    # Atribusi yang benar: yang dikompilasi adalah badnative (turunan),
    # bukan badpkg (package langsung).
    assert "badnative" in (final["error"] or "")
    assert not (proj / ".venv" / ".koch-state.json").exists()  # state tidak ditulis saat gagal


def test_handle_start_rebuilds_command_after_venv_creation(tmp_path):
    """Regresi 'No module named requests': perintah start pertama dibangun
    sebelum .venv ada (interpreter global); setelah ensure_deps membuat
    venv, perintah HARUS dibangun ulang agar memakai .venv python."""
    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    proj = runner.project_dir
    proj.mkdir(parents=True, exist_ok=True)
    (proj / "main.py").write_text("print('halo')\n", encoding="utf-8")
    (proj / "requirements.txt").write_text("requests\n", encoding="utf-8")
    runner.handle_deploy = lambda: (True, None)
    captured: dict[str, list[str]] = {}

    def fake_ensure(runtime, base):
        scripts = base / ".venv" / "Scripts"
        scripts.mkdir(parents=True, exist_ok=True)
        (scripts / "python.exe").write_text("", encoding="utf-8")

    def fake_start(cmd, runtime, label, cwd=None):
        captured["cmd"] = [str(c) for c in cmd]
        runner._bot_status = "running"

    runner.ensure_deps = fake_ensure
    runner.start_bot = fake_start
    runner.bot_running = lambda: True
    ok, error = runner.handle_start("auto", None)
    assert ok, error
    assert captured["cmd"][0].endswith(str(Path(".venv") / "Scripts" / "python.exe"))


def test_pyproject_dependency_names(tmp_path):
    module = _load_runner_module()
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\ndependencies = ["Requests>=2.31", "Pillow"]\n',
        encoding="utf-8",
    )
    assert module.pyproject_dependency_names(tmp_path) == ["Requests", "Pillow"]
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\n', encoding="utf-8")
    assert module.pyproject_dependency_names(tmp_path) == []


def test_forced_aiogram2_detection():
    module = _load_runner_module()
    assert module._forced_aiogram2([("aiogram", "aiogram==2.25.1")]) is True
    assert module._forced_aiogram2([("aiogram", "aiogram~=2.0")]) is True
    assert module._forced_aiogram2([("aiogram", "aiogram>=2.25,<3")]) is True
    assert module._forced_aiogram2([("aiogram", "aiogram>=2.25,<4")]) is False
    assert module._forced_aiogram2([("aiogram", "aiogram>=3.0")]) is False
    assert module._forced_aiogram2([("requests", "requests==2.31.0")]) is False


def test_aiogram2_on_python312_fails_fast_without_compile(tmp_path):
    """aiogram==2.25.1 di Python ≥3.12: gagal cepat dengan panduan, tanpa
    satu pun perintah pip install dijalankan (tidak ada kompilasi cl.exe)."""
    import sys as _sys

    module = _load_runner_module()
    if _sys.version_info < (3, 12):
        pytest.skip("tes ini mensimulasikan venv Python >=3.12")
    runner = _make_runner(module, tmp_path)
    proj = runner.project_dir
    proj.mkdir(parents=True, exist_ok=True)
    (proj / "main.py").write_text("print('halo')\n", encoding="utf-8")
    (proj / "requirements.txt").write_text("aiogram==2.25.1\nrequests==2.31.0\n", encoding="utf-8")
    pip_cmds: list[list[str]] = []

    def fake_stream(cmd, cwd, timeout=900, on_proc=None, env=None):
        joined = " ".join(str(c) for c in cmd)
        if "venv" in cmd:
            scripts = proj / ".venv" / "Scripts"
            scripts.mkdir(parents=True, exist_ok=True)
            (scripts / "python.exe").write_text("", encoding="utf-8")
            return 0
        pip_cmds.append([str(c) for c in cmd])
        return 0

    runner._run_stream = fake_stream
    with pytest.raises(RuntimeError, match="Python 3.11"):
        runner.ensure_deps("python")
    assert pip_cmds == []  # tidak ada kompilasi yang dicoba sama sekali
    payloads = _drain_progress(runner)
    assert payloads[-1]["status"] == "failed"
    assert "aiohttp 3.8" in (payloads[-1]["error"] or "")


def test_ensure_deps_two_phase_degrades_failing_script(tmp_path):
    """Script satu paket gagal (kelas tfjs-node) tidak membunuh instalasi lain."""
    import shutil

    module = _load_runner_module()
    if not shutil.which("node"):
        pytest.skip("node tidak tersedia di lingkungan test")
    runner = _make_runner(module, tmp_path)
    proj = runner.project_dir
    proj.mkdir(parents=True)
    (proj / "package.json").write_text(
        json.dumps({"dependencies": {"good": "1", "bad": "1"}}), encoding="utf-8"
    )
    (proj / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"good": "1", "bad": "1"}},
                    "node_modules/good": {"version": "1.0.0", "hasInstallScript": True},
                    "node_modules/bad": {"version": "1.0.0", "hasInstallScript": True},
                },
            }
        ),
        encoding="utf-8",
    )

    def fake_install(cmd, base, runtime, **kwargs):
        for name, body in (("good", "module.exports=1;\n"), ("bad", "throw new Error('no binding');\n")):
            pkg = base / "node_modules" / name
            pkg.mkdir(parents=True, exist_ok=True)
            (pkg / "package.json").write_text(json.dumps({"name": name, "main": "index.js"}), encoding="utf-8")
            (pkg / "index.js").write_text(body, encoding="utf-8")
        return 0

    def fake_stream(cmd, cwd, timeout=900, on_proc=None, env=None):
        if "rebuild" in cmd and "bad" in cmd:
            runner._output_tail = [
                "npm error node-pre-gyp ERR! install response status 404 Not Found on https://example.invalid/x.zip",
                "npm error gyp ERR! stack Error: Could not find any Visual Studio installation to use",
            ]
            return 1
        return 0

    runner._run_install_with_progress = fake_install
    runner._run_stream = fake_stream
    runner.ensure_deps("node")  # tidak raise: degradasi terbuka
    payloads = _drain_progress(runner)
    final = payloads[-1]
    assert final["status"] == "success"
    assert final["error"] and "bad" in final["error"] and "terdegradasi" in final["error"].lower()
    assert (proj / "node_modules" / ".koch-state.json").is_file()


def test_ensure_deps_skips_when_state_matches_without_progress(tmp_path):
    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    proj = runner.project_dir
    proj.mkdir(parents=True)
    (proj / "package.json").write_text('{"dependencies": {"a": "1"}}', encoding="utf-8")
    state_dir = proj / "node_modules"
    state_dir.mkdir()
    (state_dir / ".koch-state.json").write_text(
        json.dumps({"hash": module.deps_manifest_hash(proj, "node"), "runtime": "node", "node_version": runner._node_version_of(runner._select_node_executable(proj))}), encoding="utf-8"
    )
    runner.ensure_deps("node")
    lines = [item["line"] for item in runner._drain_logs()]
    assert any("sudah tersedia" in line for line in lines)
    assert not any(line.startswith("[DEPS-PROGRESS]") for line in lines)


def test_ensure_deps_without_manifests_skips_install(tmp_path):
    import sys

    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    proj = runner.project_dir
    proj.mkdir(parents=True)
    runner.ensure_deps("node")  # tanpa package.json: skip, tanpa progres
    lines = [item["line"] for item in runner._drain_logs()]
    assert any("package.json tidak ditemukan" in line for line in lines)
    assert not any(line.startswith("[DEPS-PROGRESS]") for line in lines)

    # Python tanpa requirements/pyproject: venv dibuat, instalasi dilewati.
    runner.ensure_deps("python")
    lines = [item["line"] for item in runner._drain_logs()]
    assert (proj / ".venv" / ("Scripts/python.exe" if sys.platform.startswith("win") else "bin/python")).exists() or (
        proj / ".venv"
    ).is_dir()
    assert any("melewati instalasi dependency" in line for line in lines)
    assert not any(line.startswith("[DEPS-PROGRESS]") for line in lines)


def test_preserve_runtime_state_across_deploy(tmp_path):
    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    old = runner.project_dir
    (old / ".wwebjs_auth" / "session").mkdir(parents=True)
    (old / ".wwebjs_auth" / "session" / "creds.json").write_text("sesi", encoding="utf-8")
    (old / "data").mkdir()
    (old / "data" / "bot.db").write_text("db", encoding="utf-8")
    (old / "stale.txt").write_text("sudah dihapus dari file manager", encoding="utf-8")
    (old / "node_modules" / "pkg").mkdir(parents=True)
    (old / "node_modules" / "pkg" / "index.js").write_text("x", encoding="utf-8")

    staging = tmp_path / "staging"
    (staging).mkdir()
    (staging / "main.py").write_text("baru", encoding="utf-8")
    preserved = runner._preserve_runtime_state(staging, {"main.py"})
    assert ".wwebjs_auth/session/creds.json" in preserved
    assert "data/bot.db" in preserved
    assert "stale.txt" not in preserved
    assert not any(p.startswith("node_modules") for p in preserved)
    assert (staging / ".wwebjs_auth" / "session" / "creds.json").is_file()


def test_bot_start_stop_single_process(tmp_path):
    import sys

    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    runner.project_dir.mkdir(parents=True, exist_ok=True)
    sleeper = [sys.executable, "-c", "import time; time.sleep(30)"]
    runner.start_bot(sleeper, "python", "sleeper")
    assert runner.bot_running()
    first_pid = runner._bot_proc.pid
    runner.start_bot(sleeper, "python", "sleeper")  # kedua: tidak membuat proses baru
    assert runner.bot_running() and runner._bot_proc.pid == first_pid
    runner.stop_bot()
    assert not runner.bot_running()
    assert runner._bot_proc is None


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


def test_project_setup_detection_and_mismatch_ack(app, client, fake_github, bot_store):
    user_id, csrf = login_client(app, client)
    save_config(client, csrf=csrf, rdp_password=PASSWORD)
    base = _project_dir(bot_store, user_id)
    base.mkdir(parents=True, exist_ok=True)

    # Wizard menyimpan nama + runtime + versi secara persisten.
    saved = client.post(
        "/api/bot/config",
        json={"runtime": "python", "python_version": "3.12", "project_name": "py-bot_1"},
        headers={"X-CSRF-Token": csrf},
    )
    assert saved.status_code == 200, saved.get_json()
    payload = saved.get_json()
    assert payload["project_name"] == "py-bot_1"
    assert payload["python_version"] == "3.12"

    bad_name = client.post(
        "/api/bot/config",
        json={"project_name": "../jahat"},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_name.status_code == 400
    bad_py = client.post(
        "/api/bot/config",
        json={"python_version": "2.7"},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_py.status_code == 400

    # File Node terdeteksi; runtime pilihan Python → mismatch aktif.
    (base / "package.json").write_text("{}", encoding="utf-8")
    status = client.get("/api/bot/status").get_json()
    assert status["detected_runtime"] == "node"
    assert status["runtime_mismatch"] is True

    # Keep: pengakuan disimpan, runtime tidak berubah, banner hilang.
    kept = client.post(
        "/api/bot/config",
        json={"runtime_ack": True},
        headers={"X-CSRF-Token": csrf},
    )
    assert kept.status_code == 200, kept.get_json()
    assert kept.get_json()["runtime_mismatch"] is False
    assert kept.get_json()["runtime"] == "python"

    setup_page = client.get("/bot/setup")
    assert setup_page.status_code == 200 and "Project Baru".encode() in setup_page.data
    assert b"data-setup-project-files" not in setup_page.data  # tidak ada input file deteksi terpisah
    activity_page = client.get("/bot/activity")
    assert activity_page.status_code == 200 and "Aktivitas terakhir".encode() in activity_page.data


def test_select_python_executable_prefers_toolcache_version(tmp_path, monkeypatch):
    import sys as _sys

    module = _load_runner_module()
    runner = _make_runner(module, tmp_path)
    runner._preferred_python_version = "3.12"
    fake_root = tmp_path / "tc" / "Python"
    exe = fake_root / "3.12.8" / "x64" / ("python.exe" if _sys.platform.startswith("win") else "python")
    exe.parent.mkdir(parents=True)
    exe.write_text("", encoding="utf-8")
    monkeypatch.setenv("RUNNER_TOOL_CACHE", str(tmp_path / "tc"))
    assert runner._select_python_executable(tmp_path) == str(exe)
    runner._preferred_python_version = "3.14"
    assert runner._select_python_executable(tmp_path) == _sys.executable


def test_detect_entry_nested_structures_after_project_replace(tmp_path):
    """Struktur ZIP bertingkat harus terdeteksi pada percobaan pertama —
    bukan hanya pola tepat-satu-subfolder."""
    agent_path = Path(__file__).resolve().parent.parent / "rdp" / "agent" / "koch-runner.py"
    module = SourceFileLoader("koch_runner", str(agent_path)).load_module()

    # Struktur B/C/D dengan folder saudara lain (bukan satu-satunya subfolder).
    proj = tmp_path / "Telecreatepanelnosky"
    proj.mkdir()
    (proj / "assets").mkdir()
    (proj / "docs").mkdir()
    app_dir = proj / "botapp"
    app_dir.mkdir()
    (app_dir / "app.py").write_text("", encoding="utf-8")
    (app_dir / "requirements.txt").write_text("requests\n", encoding="utf-8")
    runtime, entry = module.detect_entry(proj, "auto", None)
    assert runtime == "python" and entry == app_dir / "app.py"
    assert module.effective_project_dir(proj, "auto", None) == app_dir

    # src/main.py dengan requirements di root.
    proj2 = tmp_path / "p2"
    (proj2 / "src").mkdir(parents=True)
    (proj2 / "tests").mkdir()
    (proj2 / "src" / "main.py").write_text("", encoding="utf-8")
    (proj2 / "requirements.txt").write_text("requests\n", encoding="utf-8")
    runtime, entry = module.detect_entry(proj2, "auto", None)
    assert entry == proj2 / "src" / "main.py"
    assert module.effective_project_dir(proj2, "auto", None) == proj2

    # Ambigu: dua app.py pada kedalaman sama → tidak menebak.
    proj3 = tmp_path / "p3"
    for sub in ("a", "b"):
        (proj3 / sub).mkdir(parents=True)
        (proj3 / sub / "app.py").write_text("", encoding="utf-8")
    _runtime, entry = module.detect_entry(proj3, "auto", None)
    assert entry is None

    # Lebih dangkal menang atas yang lebih dalam.
    proj4 = tmp_path / "p4"
    (proj4 / "bot").mkdir(parents=True)
    (proj4 / "bot" / "bot.py").write_text("", encoding="utf-8")
    (proj4 / "a" / "deep").mkdir(parents=True)
    (proj4 / "a" / "deep" / "main.py").write_text("", encoding="utf-8")
    _runtime, entry = module.detect_entry(proj4, "auto", None)
    assert entry is not None and entry.name == "bot.py"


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

    # Entry eksplisit yang sudah tidak ada (project lama) tidak dipertahankan:
    # deteksi otomatis memakai main.py yang tersisa.
    runtime, entry = module.detect_entry(py_dir, "python", "custom.py")
    assert runtime == "python" and entry is not None and entry.name == "main.py"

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
