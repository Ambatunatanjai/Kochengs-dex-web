from __future__ import annotations

import base64
import io
import json
import zipfile
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.fernet import Fernet

from config import Config
from web import create_app, db
from web.github import GitHubError


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def make_persistent_zip(files: dict[str, str | bytes]) -> bytes:
    """Bangun arsip persistent-data valid untuk tes storage panel."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, content in files.items():
            name = path if path.startswith("persistent-data/") else f"persistent-data/{path}"
            archive.writestr(name, content)
    return buffer.getvalue()


class FakeGitHub:
    """Klien GitHub palsu untuk menguji alur provisioning tanpa jaringan."""

    def __init__(self, login: str = "alice") -> None:
        self.login = login
        self.repos: dict[str, dict] = {}
        self.files: dict[str, dict[str, bytes]] = {}
        self.secrets: dict[str, dict[str, str]] = {}
        self.workflow_permissions: dict[str, dict] = {}
        self.runs: dict[str, list[dict]] = {}
        self.cancelled: list[tuple[str, int]] = []
        self.deleted_secrets: list[tuple[str, str]] = []
        self.dispatched: list[tuple[str, str, str]] = []
        self.log_text: str | None = None
        self.next_run_id = 1000
        self.cancel_effective = True
        self.deleted_files: list[tuple[str, str]] = []

    def seed_repo(self, full_name: str, private: bool = True, files: dict[str, str] | None = None) -> None:
        self.repos[full_name] = {
            "full_name": full_name,
            "name": full_name.split("/")[1],
            "owner": {"login": full_name.split("/")[0]},
            "private": private,
            "default_branch": "main",
            "html_url": f"https://github.com/{full_name}",
            "size": 1 if files else 0,
            "updated_at": now_iso(),
            "pushed_at": now_iso(),
            "description": "test",
        }
        self.files[full_name] = {path: value.encode() for path, value in (files or {}).items()}
        self.runs.setdefault(full_name, [])

    # --- akun ---------------------------------------------------------
    def check_token(self):
        return {
            "id": 1,
            "login": self.login,
            "name": self.login,
            "email": None,
            "avatar_url": "",
            "scopes": "repo, workflow",
            "token_expires_at": "",
        }

    # --- repository ---------------------------------------------------
    def get_repository(self, full_name: str):
        if full_name not in self.repos:
            raise GitHubError("Not Found", status=404)
        return dict(self.repos[full_name])

    def create_repository(self, name: str, private: bool = True, description: str = ""):
        full_name = f"{self.login}/{name}"
        self.seed_repo(full_name, private=private)
        return dict(self.repos[full_name])

    def update_repository(self, full_name: str, **fields):
        self.repos[full_name].update(fields)
        return dict(self.repos[full_name])

    def delete_repository(self, full_name: str):
        self.repos.pop(full_name, None)

    def get_file_text(self, full_name: str, path: str, ref: str | None = None):
        content = self.files.get(full_name, {}).get(path)
        return content.decode("utf-8") if content is not None else None

    def get_contents(self, full_name: str, path: str, ref: str | None = None):
        content = self.files.get(full_name, {}).get(path)
        if content is None:
            return None
        return {
            "path": path,
            "content": base64.b64encode(content).decode("ascii"),
            "encoding": "base64",
            "download_url": None,
        }

    def get_workflow(self, full_name: str, workflow_file: str):
        path = f".github/workflows/{workflow_file}"
        if path not in self.files.get(full_name, {}):
            return None
        return {"id": 1, "path": path, "state": "active"}

    def upload_files(self, full_name: str, files: dict[str, bytes], message: str):
        self.files.setdefault(full_name, {}).update(files)
        self.repos[full_name]["size"] = 10
        return "deadbeef"

    def set_actions_workflow_permissions(self, full_name: str):
        self.workflow_permissions[full_name] = {"default_workflow_permissions": "write"}

    def list_workflows(self, full_name: str):
        return [
            {
                "name": "Kochengsdex RDP Session",
                "path": ".github/workflows/kochengsdex-rdp.yml",
                "state": "active",
                "html_url": f"https://github.com/{full_name}/actions/workflows/kochengsdex-rdp.yml",
            }
        ]

    # --- secrets ------------------------------------------------------
    def set_secret(self, full_name: str, name: str, value: str):
        # Cerminkan perilaku GitHubClient asli (menolak nilai kosong)
        # agar test tidak lolos saat kode memanggil set_secret("") —
        # divergensi inilah yang menyembunyikan bug "Nilai secret
        # TS_AUTHKEY kosong" pada mode gateway di produksi.
        if not value:
            raise GitHubError(f"Nilai secret {name} kosong.")
        self.secrets.setdefault(full_name, {})[name] = value

    def delete_secret(self, full_name: str, name: str):
        self.deleted_secrets.append((full_name, name))
        existed = name in self.secrets.get(full_name, {})
        self.secrets.get(full_name, {}).pop(name, None)
        return existed

    def list_secrets(self, full_name: str):
        return list(self.secrets.get(full_name, {}))

    # --- actions ------------------------------------------------------
    def dispatch_workflow(self, full_name: str, workflow_file: str, ref: str = "main"):
        self.dispatched.append((full_name, workflow_file, ref))
        self.next_run_id += 1
        run = {
            "id": self.next_run_id,
            "status": "queued",
            "conclusion": None,
            "event": "workflow_dispatch",
            "created_at": now_iso(),
            "run_started_at": None,
            "updated_at": now_iso(),
            "html_url": f"https://github.com/{full_name}/actions/runs/{self.next_run_id}",
            "display_title": "Kochengsdex RDP Session",
        }
        self.runs.setdefault(full_name, []).insert(0, run)
        return None

    def list_workflow_runs(self, full_name: str, workflow_file: str, per_page: int = 20, branch=None):
        return [dict(run) for run in self.runs.get(full_name, [])[:per_page]]

    def get_run(self, full_name: str, run_id: int):
        for run in self.runs.get(full_name, []):
            if run["id"] == run_id:
                return dict(run)
        raise GitHubError("Not Found", status=404)

    def get_run_jobs(self, full_name: str, run_id: int):
        return [
            {
                "name": "desktop",
                "status": "in_progress",
                "steps": [{"name": "Start the Kochengsdex desktop", "status": "in_progress"}],
            }
        ]

    def cancel_run(self, full_name: str, run_id: int):
        self.cancelled.append((full_name, run_id))
        if not self.cancel_effective:
            return None
        for run in self.runs.get(full_name, []):
            if run["id"] == run_id:
                run["status"] = "completed"
                run["conclusion"] = "cancelled"
                run["updated_at"] = now_iso()
        return None

    def get_tree_recursive(self, full_name: str, ref: str = "HEAD"):
        if full_name not in self.repos:
            raise GitHubError("Not Found", status=404)
        entries = [
            {"path": path, "type": "blob", "size": len(content), "sha": f"sha-{path}"}
            for path, content in sorted(self.files.get(full_name, {}).items())
        ]
        return entries, False

    def delete_file(self, full_name: str, path: str, sha: str, message: str):
        self.deleted_files.append((full_name, path))
        self.files.get(full_name, {}).pop(path, None)

    def get_file_bytes(self, full_name: str, path: str, ref: str | None = None):
        content = self.files.get(full_name, {}).get(path)
        return bytes(content) if content is not None else None

    def list_commits_for_path(self, full_name: str, path: str, per_page: int = 1):
        return [
            {
                "sha": "deadbeef",
                "commit": {"committer": {"date": now_iso()}, "author": {"date": now_iso()}},
            }
        ]

    def download_run_logs(self, full_name: str, run_id: int):
        if self.log_text is None:
            raise GitHubError("Log workflow belum tersedia. Coba lagi saat proses berjalan.", status=404)
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as bundle:
            bundle.writestr("desktop/1_Set up.txt", self.log_text)
        return buffer.getvalue()

    # --- helpers ------------------------------------------------------
    def run_for(self, full_name: str):
        runs = self.runs.get(full_name) or []
        return runs[0] if runs else None

    def mark_ready(self, full_name: str, password: str = "unused", ip: str = "100.99.1.2"):
        run = self.run_for(full_name)
        assert run is not None
        run["status"] = "in_progress"
        run["run_started_at"] = run["created_at"]
        run["updated_at"] = now_iso()
        payload = {
            "ready": True,
            "brand": "Kochengsdex",
            "hostname": f"kochengsdex-{run['id']}",
            "ip": ip,
            "username": "Kocheng",
            "port": 3389,
            "started_at": now_iso(),
            "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=45)).isoformat(timespec="seconds"),
            "run_id": str(run["id"]),
            "cpu_load_percent": 25,
            "cpu_count": 4,
            "ram_total_bytes": 16 * 1024**3,
            "ram_free_bytes": 8 * 1024**3,
            "disk_total_bytes": 14 * 1024**3,
            "disk_free_bytes": 7 * 1024**3,
            "metrics_at": now_iso(),
        }
        self.files[full_name]["connection.json"] = json.dumps(payload).encode()
        return run


@pytest.fixture(autouse=True)
def reset_runtime_state():
    from web import rdp as rdp_module

    rdp_module._active_workers.clear()
    rdp_module._repo_cache.clear()
    rdp_module._log_cache.clear()
    rdp_module._metrics_last_check.clear()
    yield
    rdp_module._active_workers.clear()
    rdp_module._repo_cache.clear()
    rdp_module._log_cache.clear()
    rdp_module._metrics_last_check.clear()


@pytest.fixture
def app(tmp_path):
    overrides = {
        "TESTING": True,
        "SECRET_KEY": "x" * 64,
        "ENCRYPTION_KEY": Fernet.generate_key().decode(),
        "DATABASE_PATH": str(tmp_path / "test.sqlite3"),
        "RDP_STORAGE_ROOT": str(tmp_path / "rdp-storage"),
        "PROVISION_ASYNC": False,
        "RATELIMIT_ENABLED": False,
        "GITHUB_CLIENT_ID": "test-client",
        "GITHUB_CLIENT_SECRET": "test-secret",
        "BOT_AGENT_BASE_URL": "https://panel.test",
        "SESSION_COOKIE_SECURE": False,
        "RUN_DISCOVERY_ATTEMPTS": 1,
        "RUN_DISCOVERY_DELAY": 0,
        "STATUS_REFRESH_SECONDS": 0,
        "LOG_CACHE_SECONDS": 0,
        # Scheduler sungguhan tidak boleh berjalan di proses tes; tick-nya
        # dipanggil eksplisit oleh tes auto-run.
        "AUTO_RUN_SCHEDULER_ENABLED": False,
        "AUTO_RUN_STOP_POLL_SECONDS": 0,
        "AUTO_RUN_STOP_TIMEOUT_SECONDS": 5,
    }
    application = create_app(Config, overrides)
    yield application


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def fake_github(monkeypatch):
    fake = FakeGitHub("alice")

    def fake_client(token, api_url=None, timeout=None):
        return fake

    monkeypatch.setattr("web.rdp.GitHubClient", fake_client)
    monkeypatch.setattr("web.rdp.client_for_user", lambda user_id, timeout=None: fake)
    monkeypatch.setattr("web.dashboard.GitHubClient", fake_client)
    monkeypatch.setattr(
        "web.rdp.validate_auth_key",
        lambda key, check_network=True: {
            "valid": True,
            "checks": [{"name": "format", "ok": True, "message": "ok"}],
            "message": "valid",
        },
    )
    return fake


def make_user(app, login="alice", github_id=1, with_oauth=True):
    with app.app_context():
        existing = db.query_one("SELECT * FROM users WHERE login = ?", (login,))
        if existing:
            user_id = int(existing["id"])
        else:
            cursor = db.execute(
                "INSERT INTO users (github_id, login, name, avatar_url, created_at, last_login_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (github_id, login, login.title(), "", db.iso(), db.iso()),
            )
            user_id = int(cursor.lastrowid)
        if with_oauth:
            from web.crypto import encrypt_text

            now = db.iso()
            db.execute(
                "INSERT INTO credentials (user_id, kind, ciphertext, metadata, validated_at, created_at, updated_at) "
                "VALUES (?, 'github_oauth', ?, ?, ?, ?, ?) "
                "ON CONFLICT(user_id, kind) DO UPDATE SET ciphertext = excluded.ciphertext",
                (user_id, encrypt_text("oauth-token"), json.dumps({"login": login}), now, now, now),
            )
        return user_id


def login_client(app, client, login="alice", github_id=1):
    user_id = make_user(app, login=login, github_id=github_id)
    sid = f"sid-{login}"
    with app.app_context():
        db.execute("DELETE FROM auth_sessions WHERE id = ?", (sid,))
        db.execute(
            "INSERT INTO auth_sessions (id, user_id, ip, user_agent, created_at, last_seen_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (sid, user_id, "127.0.0.1", "pytest", db.iso(), db.iso(), db.days_from_now(1)),
        )
    with client.session_transaction() as session:
        session["user_id"] = user_id
        session["sid"] = sid
        session["_csrf_token"] = f"csrf-{login}"
    return user_id, f"csrf-{login}"


def save_config(client, csrf="csrf-alice", **overrides):
    payload = {
        "repo_name": "kochengsdex-rdp",
        "repo_visibility": "private",
        "rdp_username": "Kocheng",
        "session_minutes": "60",
        "tailscale_auth_key": "tskey-auth-test-key-1234567890",
        "generate_password": "1",
    }
    payload.update(overrides)
    return client.post("/api/config", json=payload, headers={"X-CSRF-Token": csrf})
