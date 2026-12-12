"""Konfigurasi aplikasi Kochengsdex Web Control Panel.

Semua nilai sensitif dibaca dari environment. Jangan menaruh token asli di
file ini maupun di source code.
"""

from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def env_int(name: str, default: int) -> int:
    value = os.getenv(name)
    if value is None or value == "":
        return default
    try:
        return int(value)
    except ValueError:
        return default


def _database_path(raw: str | None) -> str:
    """Resolusi path database menjadi absolut.

    Nilai relatif (mis. ``./database/kochengsdex.sqlite3`` dari .env.example)
    selalu dijangkarkan ke root proyek, BUKAN ke working directory proses.
    Tanpa ini, aplikasi yang direstart dari direktori berbeda (systemd,
    shell lain) diam-diam memakai file database kosong yang berbeda —
    konfigurasi yang sudah disimpan tampak hilang/kembali ke default.
    """
    candidate = (raw or "").strip()
    path = Path(candidate).expanduser() if candidate else BASE_DIR / "database" / "kochengsdex.sqlite3"
    if not path.is_absolute():
        path = BASE_DIR / path
    return str(path)


class Config:
    """Konfigurasi default untuk development.

    Nilai ini dapat ditimpa lewat environment atau saat unit test.
    """

    BASE_DIR = BASE_DIR
    ENV_NAME = os.getenv("APP_ENV", "development").strip().lower()

    # --- Keamanan inti -----------------------------------------------------
    SECRET_KEY = os.getenv("SECRET_KEY", "")
    ENCRYPTION_KEY = os.getenv("ENCRYPTION_KEY", "")
    SESSION_COOKIE_NAME = "kochengsdex_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = env_bool("SESSION_COOKIE_SECURE", False)
    PERMANENT_SESSION_LIFETIME = timedelta(hours=env_int("SESSION_HOURS", 12))
    # Batas upload HTTP global dinaikkan untuk Bot Manager (upload ZIP/
    # file project < BOT_UPLOAD_MAX_BYTES lewat endpoint terautentikasi
    # khusus; werkzeug men-spool multipart besar ke temp file).
    BOT_UPLOAD_MAX_BYTES = env_int("BOT_UPLOAD_MAX_BYTES", 50 * 1024 * 1024)
    MAX_CONTENT_LENGTH = BOT_UPLOAD_MAX_BYTES + 1024 * 1024
    TRUST_PROXY = env_bool("TRUST_PROXY", False)
    PREFERRED_URL_SCHEME = "https" if env_bool("FORCE_HTTPS", False) else "http"

    # --- GitHub OAuth ------------------------------------------------------
    GITHUB_CLIENT_ID = os.getenv("GITHUB_CLIENT_ID", "")
    GITHUB_CLIENT_SECRET = os.getenv("GITHUB_CLIENT_SECRET", "")
    GITHUB_OAUTH_SCOPES = os.getenv("GITHUB_OAUTH_SCOPES", "read:user user:email repo workflow")
    GITHUB_OAUTH_CALLBACK_URL = os.getenv("GITHUB_OAUTH_CALLBACK_URL", "")
    GITHUB_API_URL = os.getenv("GITHUB_API_URL", "https://api.github.com")
    GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
    GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"

    # --- Google OAuth (opsional; aktif bila client id+secret diisi) ----------
    GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "")
    GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "")
    GOOGLE_OAUTH_CALLBACK_URL = os.getenv("GOOGLE_OAUTH_CALLBACK_URL", "")
    GOOGLE_AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
    GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
    GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
    GOOGLE_ISSUER = "https://accounts.google.com"
    GOOGLE_OAUTH_SCOPES = "openid email profile"

    # --- Administrasi ---------------------------------------------------------
    # SUPERADMIN permanen berdasarkan email yang tetap. Email ini tidak
    # dapat diubah lewat UI; role superadmin hanya diberikan pada akun
    # yang email terverifikasinya persis sama (case-insensitive).
    SUPERADMIN_EMAIL = os.getenv("SUPERADMIN_EMAIL", "kentuki" "meme@gmail.com").strip().lower()  # akun tetap

    # --- Penyimpanan -------------------------------------------------------
    DATABASE_PATH = _database_path(os.getenv("DATABASE_PATH"))
    MIGRATIONS_DIR = str(BASE_DIR / "database" / "migrations")
    RDP_TEMPLATE_DIR = str(BASE_DIR / "rdp")

    # --- Aturan RDP --------------------------------------------------------
    DEFAULT_SESSION_MINUTES = env_int("DEFAULT_SESSION_MINUTES", 350)
    MIN_SESSION_MINUTES = 5
    MAX_SESSION_MINUTES = 355
    # Preset durasi yang boleh dipilih sebelum RUN (divalidasi ulang di
    # backend; nilai di luar daftar ini ditolak bila dikirim klien).
    ALLOWED_SESSION_MINUTES = (10, 20, 60, 120, 180, 240, 300, 360)
    AUTO_RUN_SESSION_MINUTES = 360
    # Batas keras satu job GitHub-hosted runner (timeout-minutes workflow).
    RDP_JOB_TIMEOUT_MINUTES = 360

    # --- Auto-run / scheduler backend -------------------------------------
    # Scheduler adalah thread daemon di proses server (bukan timer browser):
    # ia membaca jadwal dari database sehingga tetap berjalan setelah
    # browser ditutup dan pulih otomatis setelah aplikasi restart. Klaim
    # pekerjaan memakai UPDATE atomik di DB, aman untuk multi-worker.
    AUTO_RUN_SCHEDULER_ENABLED = env_bool("AUTO_RUN_SCHEDULER_ENABLED", True)
    SCHEDULER_INTERVAL_SECONDS = env_int("SCHEDULER_INTERVAL_SECONDS", 15)
    AUTO_RUN_MAX_ATTEMPTS = env_int("AUTO_RUN_MAX_ATTEMPTS", 3)
    AUTO_RUN_RETRY_BACKOFF_SECONDS = env_int("AUTO_RUN_RETRY_BACKOFF_SECONDS", 60)
    AUTO_RUN_STOP_TIMEOUT_SECONDS = env_int("AUTO_RUN_STOP_TIMEOUT_SECONDS", 90)
    AUTO_RUN_STOP_POLL_SECONDS = env_int("AUTO_RUN_STOP_POLL_SECONDS", 3)
    # Batas panjang rantai restart otomatis berturut-turut per sesi awal
    # (0 = tanpa batas yang dikonfigurasi operator). Default 24 siklus
    # (~6 hari pada sesi 6 jam) mencegah loop tanpa akhir.
    AUTO_RUN_MAX_RESTARTS = env_int("AUTO_RUN_MAX_RESTARTS", 24)

    # --- Persistent RDP storage -------------------------------------------
    # Runner GitHub ephemeral tidak memiliki disk persisten. Data kerja
    # disimpan sebagai SATU arsip zip di storage lokal panel (bukan di Git)
    # lalu diunduh/diunggah runner lewat API agent yang terautentikasi.
    # Ini mencegah data pribadi/session/secret ikut ter-commit dan ditolak
    # GitHub push protection.
    PERSISTENT_DIR = "persistent-data"
    PERSISTENT_MAX_MB = env_int("PERSISTENT_MAX_MB", 100)
    RDP_STORAGE_MAX_FILES = env_int("RDP_STORAGE_MAX_FILES", 5000)

    # --- Bot Manager & Kocheng Runner ---------------------------------------
    # Panel harus dapat dijangkau runner dari internet (HTTPS/WSS publik).
    # Kosong = agent runner tidak dimulai (fitur bot nonaktif di sesi itu).
    BOT_AGENT_BASE_URL = os.getenv("BOT_AGENT_BASE_URL", "").strip().rstrip("/")
    BOT_MAX_EXTRACT_BYTES = env_int("BOT_MAX_EXTRACT_BYTES", 200 * 1024 * 1024)
    BOT_MAX_DOWNLOAD_BYTES = env_int("BOT_MAX_DOWNLOAD_BYTES", 100 * 1024 * 1024)
    BOT_MAX_PROJECT_FILES = env_int("BOT_MAX_PROJECT_FILES", 2000)
    BOT_LOG_RETENTION = env_int("BOT_LOG_RETENTION", 2000)
    # File project Bot Manager disimpan di storage lokal panel (bukan
    # GitHub) agar file berisi secret bot tidak ditolak Secret Scanning
    # dan tidak pernah masuk repository/log. Kuota per pengguna.
    BOT_STORAGE_ROOT = os.getenv("BOT_STORAGE_ROOT", "").strip() or str(
        BASE_DIR / "database" / "bot-projects"
    )
    BOT_STORAGE_QUOTA_MB = env_int("BOT_STORAGE_QUOTA_MB", 500)
    # Arsip persistent RDP per pengguna (zip) dan salinan backup-nya.
    # Default berada di samping BOT_STORAGE_ROOT agar tetap di volume data
    # yang sama (di produksi: /var/lib/kochengsdex/rdp-storage).
    RDP_STORAGE_ROOT = os.getenv("RDP_STORAGE_ROOT", "").strip() or str(Path(BOT_STORAGE_ROOT).parent / "rdp-storage")
    PERSISTENT_SYNC_MINUTES = env_int("PERSISTENT_SYNC_MINUTES", 5)

    # Unggahan arsip persistent (zip) bisa lebih besar dari batas upload
    # project bot. Batas global dinaikkan agar endpoint agent menerima
    # arsip hingga PERSISTENT_MAX_MB + overhead; validasi per-endpoint
    # tetap dilakukan setelah ukuran aktual diketahui.
    MAX_CONTENT_LENGTH = max(BOT_UPLOAD_MAX_BYTES, PERSISTENT_MAX_MB * 1024 * 1024) + 8 * 1024 * 1024

    # --- Resource runner & cache storage -----------------------------------
    # Kapasitas standar runner windows-latest GitHub-hosted hanya dipakai
    # sebagai label kapasitas bila snapshot aktual dari runner belum ada;
    # nilai TERPAKAI tidak pernah dikarang (None bila tidak ada sampel).
    RUNNER_STANDARD_CPU_COUNT = 4
    RUNNER_STANDARD_RAM_BYTES = 16 * 1024 * 1024 * 1024
    RUNNER_STANDARD_DISK_BYTES = 14 * 1024 * 1024 * 1024
    RUNNER_METRICS_FILE = "metrics.json"
    # Scheduler backend memperbarui cache ukuran persistent (arsip panel)
    # dan ukuran repository (GitHub API) per pengguna paling sering tiap
    # ini; kegagalan membaca mempertahankan nilai terakhir + timestamp lama.
    STORAGE_CACHE_REFRESH_MINUTES = env_int("STORAGE_CACHE_REFRESH_MINUTES", 10)
    STORAGE_CACHE_REFRESH_BATCH = env_int("STORAGE_CACHE_REFRESH_BATCH", 3)

    # --- Backup persistent data ---------------------------------------------
    # Backup adalah salinan arsip zip persistent-data yang dibuat panel
    # dan disimpan di storage server (bukan repository Git).
    BACKUP_DIR = "backups"
    BACKUP_HARD_MAX_BYTES = 500 * 1024 * 1024
    BACKUP_MAX_FILES = 2000
    DEFAULT_RDP_USER = "Kocheng"
    RDP_WORKFLOW_FILE = "kochengsdex-rdp.yml"
    RDP_WORKFLOW_NAME = "Kochengsdex RDP Session"
    RDP_PORT = 3389
    CONNECTION_FILE = "connection.json"
    MARKER_FILE = ".kochengsdex.json"
    # --- Dual mode: Tailscale (default) + Public VPS Gateway (FRP) ----------
    # Mode gateway memakai FRPS yang terpasang pada VPS publik yang sama
    # dengan panel (lihat deploy/frp/). Runner menjalankan FRPC yang
    # meneruskan port publik unik per sesi ke RDP lokal runner (3389).
    # GATEWAY_PUBLIC_HOST dan FRP_TOKEN kosong = mode gateway belum
    # dikonfigurasi administrator dan pilihan gateway ditolak backend.
    # Token bersama FRPS hanya untuk login FRPC->FRPS; otorisasi per sesi
    # (port + token sesi + masa berlaku) diperiksa plugin frps-tunnel-auth
    # terhadap tabel gateway_tunnels, jadi token bersama saja tidak cukup
    # untuk mengklaim port sesi lain.
    GATEWAY_PUBLIC_HOST = os.getenv("GATEWAY_PUBLIC_HOST", "").strip()
    GATEWAY_BIND_PORT = env_int("GATEWAY_BIND_PORT", 7000)
    GATEWAY_PORT_MIN = env_int("GATEWAY_PORT_MIN", 20000)
    GATEWAY_PORT_MAX = env_int("GATEWAY_PORT_MAX", 20099)
    FRP_TOKEN = os.getenv("FRP_TOKEN", "")
    FRP_VERSION = os.getenv("FRP_VERSION", "0.72.0").strip() or "0.72.0"
    # Verifikasi endpoint dari sisi panel sebelum status Ready (probe TCP
    # ke port publik sesi). Panel produksi berjalan pada VPS gateway itu
    # sendiri sehingga probe host default loopback; set GATEWAY_PROBE_HOST
    # ke IP publik bila panel tidak sehost dengan FRPS.
    GATEWAY_VERIFY_ENABLED = env_bool("GATEWAY_VERIFY_ENABLED", True)
    GATEWAY_PROBE_HOST = os.getenv("GATEWAY_PROBE_HOST", "127.0.0.1").strip() or "127.0.0.1"
    GATEWAY_PROBE_TIMEOUT_SECONDS = env_int("GATEWAY_PROBE_TIMEOUT_SECONDS", 3)

    RDP_REPO_DESCRIPTION = "Kochengsdex RDP session yang dikelola otomatis oleh Web Control Panel."
    # Versi template yang diunggah ke repository pengguna. Repository dengan
    # marker versi lebih lama otomatis diunggah ulang pada START/sync
    # berikutnya agar perbaikan setup.ps1/workflow benar-benar sampai ke
    # runner pengguna lama (tanpa menimpa connection.json sesi berjalan).
    RDP_TEMPLATE_VERSION = 13

    # Zona waktu tampilan seluruh aplikasi (WIB). Timestamp di database dan
    # perhitungan scheduler tetap UTC absolut; konversi ke zona ini hanya
    # dilakukan saat menampilkan kepada pengguna.
    DISPLAY_TIMEZONE = os.getenv("DISPLAY_TIMEZONE", "Asia/Jakarta").strip() or "Asia/Jakarta"

    # --- Operasi ----------------------------------------------------------
    PROVISION_ASYNC = env_bool("PROVISION_ASYNC", True)
    GITHUB_TIMEOUT = env_int("GITHUB_TIMEOUT", 30)
    STATUS_REFRESH_SECONDS = env_int("STATUS_REFRESH_SECONDS", 6)
    RUN_DISCOVERY_ATTEMPTS = env_int("RUN_DISCOVERY_ATTEMPTS", 20)
    RUN_DISCOVERY_DELAY = float(os.getenv("RUN_DISCOVERY_DELAY", "3"))
    LOG_CACHE_SECONDS = env_int("LOG_CACHE_SECONDS", 10)
    MAX_LOG_LINES = env_int("MAX_LOG_LINES", 500)
    TAILSCALE_KEY_PATTERN = r"^tskey-auth-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*$"

    # --- Rate limiting ----------------------------------------------------
    RATELIMIT_ENABLED = env_bool("RATELIMIT_ENABLED", True)
    RATELIMIT_STORAGE_URI = os.getenv("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_DEFAULT = os.getenv("RATELIMIT_DEFAULT", "240 per minute;3000 per hour")
    RATELIMIT_HEADERS_ENABLED = True

    # --- Tampilan ---------------------------------------------------------
    APP_NAME = "Kochengsdex"
    APP_TAGLINE = "Sahabat AI Nusantara"
    SUPPORT_URL = os.getenv("SUPPORT_URL", "")
    BEHIND_PROXY_COUNT = env_int("BEHIND_PROXY_COUNT", 1)

    @classmethod
    def validate(cls) -> list[str]:
        """Mengembalikan daftar masalah konfigurasi (kosong jika valid)."""

        problems: list[str] = []
        if not cls.SECRET_KEY or len(cls.SECRET_KEY) < 32:
            problems.append(
                "SECRET_KEY wajib diisi minimal 32 karakter. Buat dengan: "
                'python -c "import secrets; print(secrets.token_urlsafe(48))"'
            )
        if not cls.ENCRYPTION_KEY:
            problems.append(
                "ENCRYPTION_KEY wajib diisi. Buat dengan: "
                'python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"'
            )
        else:
            try:
                from cryptography.fernet import Fernet

                Fernet(cls.ENCRYPTION_KEY.encode("utf-8"))
            except Exception:
                problems.append("ENCRYPTION_KEY tidak valid. Gunakan kunci Fernet 32 byte (base64 urlsafe).")
        if not cls.GITHUB_CLIENT_ID or not cls.GITHUB_CLIENT_SECRET:
            problems.append("GITHUB_CLIENT_ID dan GITHUB_CLIENT_SECRET diperlukan untuk login GitHub OAuth.")
        return problems

    @classmethod
    def oauth_configured(cls) -> bool:
        return bool(cls.GITHUB_CLIENT_ID and cls.GITHUB_CLIENT_SECRET)
