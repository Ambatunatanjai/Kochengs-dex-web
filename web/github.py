"""Klien GitHub REST API yang dipakai oleh Web Control Panel.

Klien ini hanya memakai endpoint resmi GitHub. Semua token disimpan di server
dan tidak pernah dikirim ke browser.
"""

from __future__ import annotations

import base64
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Iterable

import requests
from nacl import encoding, public

DEFAULT_API = "https://api.github.com"
USER_AGENT = "Kochengsdex-Web-Control-Panel/1.0"


class GitHubError(RuntimeError):
    """Error GitHub yang aman ditampilkan ke pengguna."""

    def __init__(
        self,
        message: str,
        status: int | None = None,
        details: Any = None,
        retry_after: int | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.details = details
        self.retry_after = retry_after

    def __str__(self) -> str:
        return self.message


def _sanitize(message: str, token: str | None) -> str:
    cleaned = (message or "").strip()
    if token:
        cleaned = cleaned.replace(token, "[redacted]")
    cleaned = re.sub(r"tskey-[A-Za-z0-9-]+", "[redacted]", cleaned)
    cleaned = re.sub(r"gh[pousr]_[A-Za-z0-9]{16,}", "[redacted]", cleaned)
    cleaned = re.sub(r"github_pat_[A-Za-z0-9_]{16,}", "[redacted]", cleaned)
    return cleaned[:600]


class GitHubClient:
    def __init__(self, token: str, api_url: str = DEFAULT_API, timeout: int = 30) -> None:
        if not token or not token.strip():
            raise GitHubError("Token GitHub tidak tersedia. Simpan token terlebih dahulu.")
        self._token = token.strip()
        self.api_url = (api_url or DEFAULT_API).rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self._token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": USER_AGENT,
            }
        )

    # ------------------------------------------------------------------
    # Transport
    # ------------------------------------------------------------------
    def _url(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return f"{self.api_url}/{path.lstrip('/')}"

    def _request(self, method: str, path: str, **kwargs) -> requests.Response:
        url = self._url(path)
        try:
            response = self.session.request(method, url, timeout=self.timeout, **kwargs)
        except requests.RequestException as exc:
            raise GitHubError(
                "Tidak dapat terhubung ke GitHub API. Periksa koneksi server.",
                details=str(exc),
            ) from exc

        if response.status_code >= 400:
            self._raise_for_response(response)
        return response

    def _raise_for_response(self, response: requests.Response) -> None:
        status = response.status_code
        message = ""
        details: Any = None
        try:
            payload = response.json()
            if isinstance(payload, dict):
                message = payload.get("message") or ""
                details = payload.get("errors")
                documentation = payload.get("documentation_url")
                if documentation:
                    details = details or documentation
        except ValueError:
            message = response.text[:300]

        remaining = response.headers.get("x-ratelimit-remaining")
        reset = response.headers.get("x-ratelimit-reset")
        retry_after = None
        if status in (403, 429) and remaining == "0" and reset:
            try:
                retry_after = max(0, int(reset) - int(datetime.now(timezone.utc).timestamp()))
            except ValueError:
                retry_after = None
            message = "Kuota GitHub API habis. Coba lagi beberapa saat lagi."

        if status == 401:
            message = (
                "Token GitHub tidak valid atau sudah kedaluwarsa. Hubungkan ulang akun GitHub atau simpan token baru."
            )
        elif status == 403 and remaining != "0":
            message = (
                "Izin GitHub tidak mencukupi. Token membutuhkan akses repo, "
                "workflow, actions, dan secrets. " + _sanitize(message, self._token)
            )
        elif status == 404:
            message = message or "Sumber daya GitHub tidak ditemukan."
        elif status == 422:
            message = "GitHub menolak permintaan: " + _sanitize(message, self._token)
        elif status == 409 and "empty" in (message or "").lower():
            message = "Repository GitHub masih kosong."

        raise GitHubError(
            _sanitize(message, self._token) or f"GitHub API error (HTTP {status}).",
            status=status,
            details=details,
            retry_after=retry_after,
        )

    def _json(self, method: str, path: str, expected: Iterable[int] = (200, 201, 204), **kwargs) -> Any:
        response = self._request(method, path, **kwargs)
        if response.status_code not in expected:
            raise GitHubError(
                f"Respons GitHub tidak terduga (HTTP {response.status_code}).",
                status=response.status_code,
            )
        if response.status_code == 204 or not response.content:
            return None
        try:
            return response.json()
        except ValueError as exc:
            raise GitHubError("GitHub mengembalikan respons yang tidak valid.") from exc

    # ------------------------------------------------------------------
    # Akun
    # ------------------------------------------------------------------
    def check_token(self) -> dict[str, Any]:
        response = self._request("GET", "/user")
        try:
            user = response.json()
        except ValueError as exc:
            raise GitHubError("Respons akun GitHub tidak valid.") from exc
        return {
            "id": user.get("id"),
            "login": user.get("login"),
            "name": user.get("name"),
            "email": user.get("email"),
            "avatar_url": user.get("avatar_url"),
            "scopes": response.headers.get("x-oauth-scopes", ""),
            "token_expires_at": response.headers.get("github-authentication-token-expiration", ""),
        }

    # ------------------------------------------------------------------
    # Repository
    # ------------------------------------------------------------------
    def get_repository(self, full_name: str) -> dict[str, Any]:
        return self._json("GET", f"/repos/{full_name}")

    def repository_exists(self, full_name: str) -> bool:
        try:
            self.get_repository(full_name)
            return True
        except GitHubError as exc:
            if exc.status == 404:
                return False
            raise

    def create_repository(
        self,
        name: str,
        private: bool = True,
        description: str = "",
    ) -> dict[str, Any]:
        payload = {
            "name": name,
            "private": bool(private),
            "description": description[:350],
            "auto_init": False,
            "has_issues": False,
            "has_projects": False,
            "has_wiki": False,
        }
        return self._json("POST", "/user/repos", json=payload)

    def delete_repository(self, full_name: str) -> None:
        self._json("DELETE", f"/repos/{full_name}", expected=(204, 200))

    def update_repository(self, full_name: str, **fields: Any) -> dict[str, Any]:
        return self._json("PATCH", f"/repos/{full_name}", json=fields)

    def list_workflows(self, full_name: str) -> list[dict[str, Any]]:
        data = self._json(
            "GET",
            f"/repos/{full_name}/actions/workflows",
            params={"per_page": 50},
        )
        return list((data or {}).get("workflows", []))

    def get_contents(
        self, full_name: str, path: str, ref: str | None = None
    ) -> dict[str, Any] | list[dict[str, Any]] | None:
        params = {"ref": ref} if ref else None
        try:
            data = self._json("GET", f"/repos/{full_name}/contents/{path}", params=params)
        except GitHubError as exc:
            if exc.status == 404:
                return None
            raise
        return data

    def get_file_text(self, full_name: str, path: str, ref: str | None = None) -> str | None:
        contents = self.get_contents(full_name, path, ref=ref)
        if contents is None:
            return None
        if isinstance(contents, list):
            raise GitHubError(f"'{path}' adalah direktori, bukan file.")
        content = contents.get("content")
        if content:
            try:
                return base64.b64decode(content).decode("utf-8")
            except (ValueError, UnicodeDecodeError) as exc:
                raise GitHubError(f"Tidak dapat membaca '{path}' dari GitHub.") from exc

        # File besar dikembalikan GitHub tanpa isi base64. Ambil versi mentah
        # lewat API yang sama agar token tidak pernah dikirim ke host lain.
        params = {"ref": ref} if ref else None
        response = self._request(
            "GET",
            f"/repos/{full_name}/contents/{path}",
            params=params,
            headers={"Accept": "application/vnd.github.raw"},
            allow_redirects=True,
        )
        if response.status_code == 200 and response.content:
            return response.text
        return None

    def upload_files(
        self,
        full_name: str,
        files: dict[str, bytes],
        message: str,
    ) -> str:
        """Unggah semua file: coba Git Data API (satu commit), lalu fallback
        Contents API per file. Fallback memastikan repository tetap terisi
        bila jalur Git Data ditolak/diinterupsi di tengah jalan."""
        if not files:
            raise GitHubError("Tidak ada file proyek yang akan diunggah.")
        try:
            return self._upload_via_git_data(full_name, files, message)
        except GitHubError as primary:
            try:
                return self._upload_via_contents(full_name, files, message)
            except GitHubError as secondary:
                raise GitHubError(
                    f"Upload file proyek gagal melalui Git Data API ({primary}) dan Contents API ({secondary}).",
                    status=primary.status or secondary.status,
                ) from secondary

    def _upload_via_git_data(
        self,
        full_name: str,
        files: dict[str, bytes],
        message: str,
    ) -> str:
        """Membuat satu commit berisi semua file memakai Git Data API."""

        repo = self.get_repository(full_name)
        branch = repo.get("default_branch") or "main"
        head_sha: str | None = None
        base_tree: str | None = None

        try:
            ref = self._json("GET", f"/repos/{full_name}/git/ref/heads/{branch}")
            head_sha = (ref or {}).get("object", {}).get("sha")
            if head_sha:
                commit = self._json("GET", f"/repos/{full_name}/git/commits/{head_sha}")
                base_tree = (commit or {}).get("tree", {}).get("sha")
        except GitHubError as exc:
            if exc.status not in (404, 409):
                raise

        def create_blob(item: tuple[str, bytes]) -> dict[str, Any]:
            path, content = item
            client = GitHubClient(self._token, api_url=self.api_url, timeout=self.timeout)
            client.session = self.session
            blob = client._json(
                "POST",
                f"/repos/{full_name}/git/blobs",
                json={
                    "content": base64.b64encode(content).decode("ascii"),
                    "encoding": "base64",
                },
            )
            return {
                "path": path.replace("\\", "/"),
                "mode": "100644",
                "type": "blob",
                "sha": blob["sha"],
            }

        items = list(files.items())
        if len(items) == 1:
            tree_entries = [create_blob(items[0])]
        else:
            # Blob dibuat paralel: repo tidak dibiarkan setengah terisi
            # lebih lama dari yang diperlukan.
            with ThreadPoolExecutor(max_workers=4) as pool:
                tree_entries = list(pool.map(create_blob, items))

        tree_payload: dict[str, Any] = {"tree": tree_entries}
        if base_tree:
            tree_payload["base_tree"] = base_tree
        tree = self._json("POST", f"/repos/{full_name}/git/trees", json=tree_payload)

        commit_payload: dict[str, Any] = {
            "message": message[:200],
            "tree": tree["sha"],
        }
        if head_sha:
            commit_payload["parents"] = [head_sha]
        new_commit = self._json("POST", f"/repos/{full_name}/git/commits", json=commit_payload)

        if head_sha:
            self._json(
                "PATCH",
                f"/repos/{full_name}/git/refs/heads/{branch}",
                json={"sha": new_commit["sha"], "force": False},
            )
        else:
            self._json(
                "POST",
                f"/repos/{full_name}/git/refs",
                json={"ref": f"refs/heads/{branch}", "sha": new_commit["sha"]},
            )
        return new_commit["sha"]

    def _upload_via_contents(
        self,
        full_name: str,
        files: dict[str, bytes],
        message: str,
    ) -> str:
        """Fallback: tulis tiap file lewat Contents API. GitHub membuat
        branch default secara otomatis pada PUT pertama di repo kosong."""
        for path, content in files.items():
            relative = path.replace("\\", "/")
            existing = self.get_contents(full_name, relative)
            payload: dict[str, Any] = {
                "message": message[:200],
                "content": base64.b64encode(content).decode("ascii"),
            }
            if isinstance(existing, dict) and existing.get("sha"):
                payload["sha"] = existing["sha"]
            self._json(
                "PUT",
                f"/repos/{full_name}/contents/{relative}",
                json=payload,
                expected=(200, 201),
            )
        return "contents-api"

    def set_actions_workflow_permissions(self, full_name: str) -> None:
        try:
            self._json(
                "PUT",
                f"/repos/{full_name}/actions/permissions/workflow",
                json={
                    "default_workflow_permissions": "write",
                    "can_approve_pull_request_reviews": False,
                },
            )
        except GitHubError as exc:
            # Token fine-grained tanpa izin Actions tidak boleh membuat sesi
            # tetap berjalan, tetapi pesan harus jelas bagi pengguna.
            if exc.status in (403, 404):
                raise GitHubError(
                    "Tidak dapat mengatur izin workflow repository. "
                    "Pastikan token memiliki izin Actions/Workflows (write).",
                    status=exc.status,
                ) from exc
            raise

    # ------------------------------------------------------------------
    # Actions secrets
    # ------------------------------------------------------------------
    def set_secret(self, full_name: str, name: str, value: str) -> None:
        if not value:
            raise GitHubError(f"Nilai secret {name} kosong.")
        key_data = self._json("GET", f"/repos/{full_name}/actions/secrets/public-key")
        try:
            public_key = public.PublicKey(key_data["key"].encode("utf-8"), encoding.Base64Encoder())
            sealed_box = public.SealedBox(public_key)
            encrypted = base64.b64encode(sealed_box.encrypt(value.encode("utf-8"))).decode("utf-8")
        except Exception as exc:  # pragma: no cover - kegagalan library
            raise GitHubError("Tidak dapat mengenkripsi secret untuk GitHub.") from exc
        self._json(
            "PUT",
            f"/repos/{full_name}/actions/secrets/{name}",
            json={"encrypted_value": encrypted, "key_id": key_data["key_id"]},
            expected=(201, 204, 200),
        )

    def delete_secret(self, full_name: str, name: str) -> bool:
        """Hapus secret dari repository. Mengembalikan True bila terhapus.

        Dipakai untuk membersihkan secret mode lain yang tertinggal
        (mis. TS_AUTHKEY pada sesi gateway). Secret yang memang tidak
        ada bukan error (idempotent). Nilai kosong TIDAK dapat dipakai
        untuk "menghapus" secret lewat set_secret — GitHubClient
        menolak nilai kosong di sana, jadi pembersihan harus lewat
        endpoint DELETE ini.
        """
        try:
            self._json(
                "DELETE",
                f"/repos/{full_name}/actions/secrets/{name}",
                expected=(204, 200),
            )
            return True
        except GitHubError as exc:
            if exc.status == 404:
                return False
            raise

    def list_secrets(self, full_name: str) -> list[str] | None:
        try:
            data = self._json(
                "GET",
                f"/repos/{full_name}/actions/secrets",
                params={"per_page": 100},
            )
            return [item.get("name") for item in (data or {}).get("secrets", [])]
        except GitHubError as exc:
            if exc.status in (403, 404):
                return None
            raise

    # ------------------------------------------------------------------
    # Actions workflows
    # ------------------------------------------------------------------
    def get_workflow(self, full_name: str, workflow_file: str) -> dict[str, Any] | None:
        try:
            return self._json("GET", f"/repos/{full_name}/actions/workflows/{workflow_file}")
        except GitHubError as exc:
            if exc.status == 404:
                return None
            raise

    def dispatch_workflow(self, full_name: str, workflow_file: str, ref: str = "main") -> None:
        self._json(
            "POST",
            f"/repos/{full_name}/actions/workflows/{workflow_file}/dispatches",
            json={"ref": ref},
            expected=(204, 201, 200),
        )

    def list_workflow_runs(
        self,
        full_name: str,
        workflow_file: str,
        per_page: int = 20,
        branch: str | None = None,
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"per_page": per_page}
        if branch:
            params["branch"] = branch
        data = self._json(
            "GET",
            f"/repos/{full_name}/actions/workflows/{workflow_file}/runs",
            params=params,
        )
        return list((data or {}).get("workflow_runs", []))

    def get_run(self, full_name: str, run_id: int) -> dict[str, Any]:
        return self._json("GET", f"/repos/{full_name}/actions/runs/{run_id}")

    def get_run_jobs(self, full_name: str, run_id: int) -> list[dict[str, Any]]:
        data = self._json(
            "GET",
            f"/repos/{full_name}/actions/runs/{run_id}/jobs",
            params={"per_page": 50},
        )
        return list((data or {}).get("jobs", []))

    def cancel_run(self, full_name: str, run_id: int) -> None:
        self._json(
            "POST",
            f"/repos/{full_name}/actions/runs/{run_id}/cancel",
            expected=(202, 204, 200, 409),
        )

    def delete_file(self, full_name: str, path: str, sha: str, message: str) -> None:
        """Hapus satu file lewat Contents API (dipakai reset persistent data)."""
        self._json(
            "DELETE",
            f"/repos/{full_name}/contents/{path}",
            json={"message": message[:200], "sha": sha},
            expected=(200, 204),
        )

    def get_tree_recursive(self, full_name: str, ref: str = "HEAD") -> tuple[list[dict[str, Any]], bool]:
        """Daftar seluruh tree repository (rekursif) + flag truncated GitHub."""
        data = self._json(
            "GET",
            f"/repos/{full_name}/git/trees/{ref}",
            params={"recursive": "1"},
        )
        return list((data or {}).get("tree", [])), bool((data or {}).get("truncated"))

    def get_file_bytes(self, full_name: str, path: str, ref: str | None = None) -> bytes | None:
        """Baca file sebagai bytes mentah (backup/restore tidak merusak biner)."""
        contents = self.get_contents(full_name, path, ref=ref)
        if contents is None:
            return None
        if isinstance(contents, list):
            raise GitHubError(f"'{path}' adalah direktori, bukan file.")
        content = contents.get("content")
        if content:
            try:
                return base64.b64decode(content)
            except (ValueError, TypeError) as exc:
                raise GitHubError(f"Tidak dapat membaca '{path}' dari GitHub.") from exc
        params = {"ref": ref} if ref else None
        response = self._request(
            "GET",
            f"/repos/{full_name}/contents/{path}",
            params=params,
            headers={"Accept": "application/vnd.github.raw"},
            allow_redirects=True,
        )
        if response.status_code == 200 and response.content:
            return response.content
        return None

    def list_commits_for_path(self, full_name: str, path: str, per_page: int = 1) -> list[dict[str, Any]]:
        data = self._json(
            "GET",
            f"/repos/{full_name}/commits",
            params={"path": path, "per_page": per_page},
        )
        return list(data or [])

    def download_run_logs(self, full_name: str, run_id: int) -> bytes:
        try:
            response = self._request(
                "GET",
                f"/repos/{full_name}/actions/runs/{run_id}/logs",
                allow_redirects=True,
            )
        except GitHubError as exc:
            if exc.status in (404, 410):
                raise GitHubError(
                    "Log workflow belum tersedia. Coba lagi saat proses berjalan.",
                    status=exc.status,
                ) from exc
            raise
        if not response.content.startswith(b"PK"):
            raise GitHubError("Log workflow tidak dapat dibaca.")
        return response.content
