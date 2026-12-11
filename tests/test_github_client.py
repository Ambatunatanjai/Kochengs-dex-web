from __future__ import annotations

import base64

import pytest
from nacl import public

from web.github import GitHubClient, GitHubError


class FakeResponse:
    def __init__(
        self, status: int = 200, payload=None, headers: dict | None = None, text: str = "", content: bytes | None = None
    ):
        self.status_code = status
        self._payload = payload
        self.headers = headers or {}
        self.text = text
        if content is None:
            content = b"{}" if payload is not None else b""
        self.content = content
        self.is_redirect = 300 <= status < 400

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class FakeSession:
    def __init__(self, handler):
        self.handler = handler
        self.calls: list[tuple[str, str, dict]] = []

    def request(self, method, url, timeout=None, **kwargs):
        path = url.split("https://api.github.com", 1)[-1]
        self.calls.append((method, path, kwargs))
        return self.handler(method, path, kwargs)


def make_client(handler, token="ghp_secret_token_value_1234567890"):
    client = GitHubClient(token)
    client.session = FakeSession(handler)
    return client


def test_check_token_and_sanitized_errors():
    def handler(method, path, kwargs):
        if path == "/user":
            return FakeResponse(
                payload={"id": 1, "login": "alice", "name": "Alice", "avatar_url": ""},
                headers={"x-oauth-scopes": "repo, workflow"},
            )
        return FakeResponse(status=401, payload={"message": "Bad credentials"})

    client = make_client(handler)
    info = client.check_token()
    assert info["login"] == "alice"
    assert info["scopes"] == "repo, workflow"

    with pytest.raises(GitHubError) as exc:
        client.get_repository("alice/demo")
    assert exc.value.status == 401
    assert "ghp_secret_token_value" not in str(exc.value)


def test_upload_files_creates_first_commit():
    commit_payloads: list[dict] = []

    def handler(method, path, kwargs):
        if method == "GET" and path == "/repos/alice/demo":
            return FakeResponse(payload={"default_branch": "main", "full_name": "alice/demo"})
        if method == "GET" and path == "/repos/alice/demo/git/ref/heads/main":
            return FakeResponse(status=404, payload={"message": "Not Found"})
        if method == "POST" and path == "/repos/alice/demo/git/blobs":
            return FakeResponse(status=201, payload={"sha": f"blob-{len(commit_payloads)}"})
        if method == "POST" and path == "/repos/alice/demo/git/trees":
            return FakeResponse(status=201, payload={"sha": "tree-sha"})
        if method == "POST" and path == "/repos/alice/demo/git/commits":
            commit_payloads.append(kwargs["json"])
            return FakeResponse(status=201, payload={"sha": "commit-sha"})
        if method == "POST" and path == "/repos/alice/demo/git/refs":
            assert kwargs["json"]["sha"] == "commit-sha"
            return FakeResponse(status=201, payload={})
        raise AssertionError(f"unexpected call {method} {path}")

    client = make_client(handler)
    sha = client.upload_files("alice/demo", {"README.md": b"hello", "scripts\\run.ps1": b"code"}, "initial")
    assert sha == "commit-sha"
    assert commit_payloads[0]["tree"] == "tree-sha"
    assert "parents" not in commit_payloads[0]

    tree_call = next(call for call in client.session.calls if call[1].endswith("/git/trees"))
    paths = [entry["path"] for entry in tree_call[2]["json"]["tree"]]
    assert "README.md" in paths
    assert "scripts/run.ps1" in paths


def test_upload_files_updates_existing_branch():
    commit_payloads: list[dict] = []

    def handler(method, path, kwargs):
        if method == "GET" and path == "/repos/alice/demo":
            return FakeResponse(payload={"default_branch": "main"})
        if method == "GET" and path == "/repos/alice/demo/git/ref/heads/main":
            return FakeResponse(payload={"object": {"sha": "head-sha"}})
        if method == "GET" and path == "/repos/alice/demo/git/commits/head-sha":
            return FakeResponse(payload={"tree": {"sha": "base-tree"}})
        if method == "POST" and path.endswith("/git/blobs"):
            return FakeResponse(status=201, payload={"sha": "blob-sha"})
        if method == "POST" and path.endswith("/git/trees"):
            assert kwargs["json"]["base_tree"] == "base-tree"
            return FakeResponse(status=201, payload={"sha": "new-tree"})
        if method == "POST" and path.endswith("/git/commits"):
            commit_payloads.append(kwargs["json"])
            return FakeResponse(status=201, payload={"sha": "new-commit"})
        if method == "PATCH" and path.endswith("/git/refs/heads/main"):
            assert kwargs["json"]["sha"] == "new-commit"
            assert kwargs["json"]["force"] is False
            return FakeResponse(payload={"ref": "refs/heads/main"})
        raise AssertionError(f"unexpected call {method} {path}")

    client = make_client(handler)
    assert client.upload_files("alice/demo", {"file.txt": b"data"}, "update") == "new-commit"
    assert commit_payloads[0]["parents"] == ["head-sha"]


def test_upload_files_falls_back_to_contents_api_when_git_data_fails():
    put_paths: list[str] = []

    def handler(method, path, kwargs):
        if method == "GET" and path == "/repos/alice/demo":
            return FakeResponse(payload={"default_branch": "main", "full_name": "alice/demo"})
        if method == "GET" and path == "/repos/alice/demo/git/ref/heads/main":
            return FakeResponse(status=409, payload={"message": "Git Repository is empty"})
        if method == "POST" and path.endswith("/git/blobs"):
            return FakeResponse(status=403, payload={"message": "Forbidden"})
        if method == "GET" and path.startswith("/repos/alice/demo/contents/"):
            return FakeResponse(status=404, payload={"message": "Not Found"})
        if method == "PUT" and path.startswith("/repos/alice/demo/contents/"):
            put_paths.append(path)
            return FakeResponse(status=201, payload={"content": {"sha": "x"}})
        raise AssertionError(f"unexpected call {method} {path}")

    client = make_client(handler)
    result = client.upload_files(
        "alice/demo",
        {"README.md": b"hello", ".github/workflows/kochengsdex-rdp.yml": b"on: workflow_dispatch\n"},
        "fallback",
    )
    assert result == "contents-api"
    assert any(p.endswith("/contents/README.md") for p in put_paths)
    assert any(p.endswith("/contents/.github/workflows/kochengsdex-rdp.yml") for p in put_paths)


def test_set_secret_encrypts_with_repository_public_key():
    private_key = public.PrivateKey.generate()
    public_b64 = base64.b64encode(bytes(private_key.public_key)).decode("ascii")
    stored: dict = {}

    def handler(method, path, kwargs):
        if method == "GET" and path == "/repos/alice/demo/actions/secrets/public-key":
            return FakeResponse(payload={"key": public_b64, "key_id": "key-1"})
        if method == "PUT" and path == "/repos/alice/demo/actions/secrets/TS_AUTHKEY":
            stored.update(kwargs["json"])
            return FakeResponse(status=201, payload=None, content=b"")
        raise AssertionError(f"unexpected call {method} {path}")

    client = make_client(handler)
    client.set_secret("alice/demo", "TS_AUTHKEY", "tskey-auth-abc123")

    assert stored["key_id"] == "key-1"
    box = public.SealedBox(private_key)
    decrypted = box.decrypt(base64.b64decode(stored["encrypted_value"])).decode()
    assert decrypted == "tskey-auth-abc123"


def test_set_secret_rejects_empty_value():
    def handler(method, path, kwargs):
        raise AssertionError(f"unexpected call {method} {path}")

    client = make_client(handler)
    with pytest.raises(GitHubError, match="kosong"):
        client.set_secret("alice/demo", "TS_AUTHKEY", "")


def test_delete_secret_uses_delete_endpoint_and_tolerates_missing():
    calls: list[tuple[str, str]] = []

    def handler(method, path, kwargs):
        calls.append((method, path))
        if method == "DELETE" and path == "/repos/alice/demo/actions/secrets/TS_AUTHKEY":
            return FakeResponse(status=204, payload=None, content=b"")
        if method == "DELETE" and path == "/repos/alice/demo/actions/secrets/FRP_TOKEN":
            return FakeResponse(status=404, payload={"message": "Not Found"})
        raise AssertionError(f"unexpected call {method} {path}")

    client = make_client(handler)
    assert client.delete_secret("alice/demo", "TS_AUTHKEY") is True
    assert client.delete_secret("alice/demo", "FRP_TOKEN") is False
    assert calls == [
        ("DELETE", "/repos/alice/demo/actions/secrets/TS_AUTHKEY"),
        ("DELETE", "/repos/alice/demo/actions/secrets/FRP_TOKEN"),
    ]


def test_large_file_uses_raw_contents_endpoint_without_external_download():
    def handler(method, path, kwargs):
        if method == "GET" and path == "/repos/alice/demo/contents/connection.json":
            if kwargs.get("headers", {}).get("Accept") == "application/vnd.github.raw":
                return FakeResponse(text='{"ready": true}', content=b'{"ready": true}')
            return FakeResponse(
                payload={
                    "content": "",
                    "encoding": "none",
                    "download_url": "https://evil.example/connection.json",
                }
            )
        raise AssertionError(f"unexpected call {method} {path}")

    client = make_client(handler)
    text = client.get_file_text("alice/demo", "connection.json")
    assert text == '{"ready": true}'
    assert all("evil.example" not in call[1] for call in client.session.calls)


def test_rate_limit_error_message():
    def handler(method, path, kwargs):
        return FakeResponse(
            status=403,
            payload={"message": "API rate limit exceeded"},
            headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "9999999999"},
        )

    client = make_client(handler)
    with pytest.raises(GitHubError) as exc:
        client.list_workflow_runs("alice/demo", "kochengsdex-rdp.yml")
    assert "Kuota GitHub API habis" in str(exc.value)
    assert exc.value.retry_after is not None
