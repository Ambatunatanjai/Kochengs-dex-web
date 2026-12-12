# Kochengsdex Web Control Panel

Panel web multi-user untuk membuat dan mengelola sesi **Windows Remote Desktop**
melalui GitHub Actions. Setiap pengguna login dengan GitHub, menyimpan
konfigurasi Tailscale, lalu panel secara otomatis:

1. membuat repository privat milik pengguna,
2. mengunggah proyek Kochengsdex RDP (workflow, `scripts/setup.ps1`, wallpaper),
3. mengatur Actions secrets (`TS_AUTHKEY`, `RDP_USER`, `RDP_PASSWORD`,
   `SESSION_MINUTES`),
4. menjalankan workflow `Kochengsdex RDP Session`,
5. memantau log dan status secara langsung,
6. menampilkan IP Tailscale, port, username, password, hostname, waktu mulai,
   dan waktu kedaluwarsa.

Tidak ada port RDP yang dibuka ke internet publik pada mode default.
Desktop hanya dapat dijangkau melalui tailnet Tailscale pengguna.

### Dual mode: Tailscale (default) + Public VPS Gateway

Pengguna dapat memilih metode koneksi per sesi di halaman RDP/Kontrol RDP
(tersimpan sebagai preferensi; Tailscale selalu default pengguna baru/lama):

1. **Tailscale (Recommended)** — perilaku lama persis: runner bergabung ke
   tailnet pengguna, RDP hanya dari rentang tailnet, tanpa port publik.
2. **Public VPS Gateway (No Tailscale)** — runner menjalankan FRPC yang
   membuat tunnel keluar ke FRPS pada VPS publik panel. Setiap sesi
   mendapat satu port publik unik dari rentang `GATEWAY_PORT_MIN`–`MAX`
   (default 20000–20099) dan pengguna cukup menghubungkan Windows App ke
   `IP_VPS:port` dengan username/password Windows sesi. Auth key Tailscale
   tidak wajib pada mode ini.

Keamanan gateway: FRPC→FRPS memakai TLS paksa FRP dan token VPS; di atas
itu plugin `frps-tunnel-auth` (deploy/frp/) memeriksa token sesi acak per
sesi, nama proxy, port alokasi, dan masa berlaku terhadap tabel
`gateway_tunnels` sebelum proxy diikat FRPS — token VPS bersama saja tidak
dapat mengklaim port sesi lain. Panel hanya menyatakan Ready setelah
identitas tunnel dari runner cocok dengan alokasi panel **dan** probe TCP
panel ke endpoint publik sesi berhasil. Instalasi VPS (FRPS v0.72.0,
systemd, plugin, UFW, dan aturan Azure NSG yang wajib dibuka manual di
Azure Portal) didokumentasikan di `deploy/frp/README.md`.

> **Status**: aplikasi Flask + Jinja2 + HTML/CSS/JavaScript murni. Tidak ada
> React/Next/Vue/Node di frontend. Database awal SQLite dan seluruh akses data
> terpusat di `web/db.py` agar mudah dipindahkan ke PostgreSQL.

## Fitur

- Login GitHub OAuth dengan scope `read:user user:email repo workflow`.
- Isolasi penuh per akun GitHub: repository, token, sesi, log, dan audit.
- Token, Tailscale auth key, dan password RDP dienkripsi dengan Fernet di
  backend. Browser tidak pernah menerima token atau ciphertext.
- CSRF protection, rate limiting, security headers/CSP, cookie `HttpOnly`
  `SameSite=Lax`, dan audit log.
- Provisioning otomatis dengan progress per tahap.
- Monitoring log GitHub Actions dengan penyaringan kredensial.
- Tombol START / STOP / RESTART. STOP baru dinyatakan berhasil setelah GitHub
  mengonfirmasi workflow berhenti.
- Pilihan masa aktif sesi sebelum RUN: 10 menit, 20 menit, 1–6 jam (preset
  divalidasi backend). Countdown dihitung dari `started_at`/`expires_at`
  versi server yang tersimpan di database — tidak reset saat halaman
  dimuat ulang — dan sesi dihentikan otomatis saat habis oleh scheduler
  backend.
- Auto-run khusus durasi 6 jam: scheduler backend menjalankan kembali RDP
  setelah sesi sebelumnya terkonfirmasi berhenti (tidak bergantung browser,
  pulih setelah aplikasi restart, retry terbatas, berhenti bila akun
  dibanned atau batas rantai restart tercapai). STOP manual mematikan
  auto-run sesi tersebut.
- **Simpan Data RDP** (persistent storage): data kerja di
  `C:\KochengsdexData`, Desktop, Documents, Downloads, Pictures, Music, dan
  Videos disimpan sebagai satu arsip zip di storage panel Kochengsdex —
  bukan di repository GitHub. Arsip di-restore sebelum sesi siap dan
  diunggah berkala selama sesi berjalan, sehingga tetap tersedia pada
  sesi/IP berikutnya tanpa pernah masuk commit. Toggle aktif/nonaktif tidak
  menghapus data lama; tombol **Reset Data RDP** menghapus arsip dan
  backup-nya secara permanen setelah konfirmasi (hanya milik pengguna yang
  bersangkutan, dan hanya saat tidak ada sesi aktif).
- Halaman terpisah per fungsi: **Dashboard** (ringkasan status RDP, resource
  runner aktual CPU/RAM/disk dari snapshot runner, ukuran penyimpanan &
  repository yang diperbarui berkala scheduler), **RDP** (info koneksi,
  dropdown durasi, auto-run, persistent storage), **Kontrol RDP**
  (Start/Stop/Restart), **Activity Log** (timeline aktivitas dengan filter
  tingkat/sumber/pencarian), **Backup** (salinan arsip zip persistent-data
  di storage panel: buat, pulihkan, hapus — hanya saat tidak ada sesi aktif),
  Live Monitor, Repository, dan Pengaturan. Auto-backup berkala di backend
  dapat dipilih preset 5 menit–24 jam atau custom 1–10080 menit (tersimpan
  per pengguna, status kegagalan terakhir ditampilkan). Seluruh waktu yang
  ditampilkan memakai WIB (Asia/Jakarta); timestamp di database tetap UTC.
- Tombol salin IP/username/password dan panduan koneksi RDP.
- Satu sesi aktif per pengguna, dijaga oleh partial unique index di database.
- Template proyek RDP dapat disinkronkan ulang tanpa menimpa `connection.json`
  milik sesi berjalan.
- Health check `/healthz`, Dockerfile, docker-compose, dan konfigurasi Gunicorn.

## Arsitektur singkat

```text
Browser (HTML/CSS/JS)
   │  cookie sesi + X-CSRF-Token
   ▼
Flask app factory (web/__init__.py)
   ├── auth        : GitHub OAuth, sesi login, revoke session
   ├── dashboard   : halaman + JSON API
   ├── rdp         : provisioning, monitoring, stop/restart, log redaction
   ├── github      : REST client repository, secrets, workflow, log
   ├── tailscale   : validasi format auth key + keterjangkauan server
   ├── security    : CSRF, header, audit, session
   └── db          : SQLite helper + migrasi
   ▼
SQLite (users, credentials, rdp_configs, rdp_sessions, logs)
   │
   └── worker thread per START → GitHub API
                                  ├── repository + commit file proyek
                                  ├── Actions secrets
                                  └── workflow_dispatch
```

`rdp/` adalah template proyek yang diunggah ke repository setiap pengguna.
Folder `Kochengs-dex-main/` hanya referensi lokal dan tidak di-commit.

## Menjalankan secara lokal

Prasyarat: Python 3.11+ (disarankan 3.12), akses internet ke GitHub dan
Tailscale.

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux/macOS
source .venv/bin/activate

pip install -r requirements.txt
copy .env.example .env      # Windows
cp .env.example .env        # Linux/macOS
```

Buat kunci keamanan:

```bash
python -c "import secrets; print('SECRET_KEY=' + secrets.token_urlsafe(48))"
python -c "from cryptography.fernet import Fernet; print('ENCRYPTION_KEY=' + Fernet.generate_key().decode())"
```

Atau gunakan CLI setelah app dapat dimuat:

```bash
python -m flask --app wsgi:app generate-keys
python -m flask --app wsgi:app check-config
```

Isi `.env` minimal:

```ini
APP_ENV=development
SECRET_KEY=...
ENCRYPTION_KEY=...
GITHUB_CLIENT_ID=...
GITHUB_CLIENT_SECRET=...
# Opsional (login Google). Redirect URI yang didaftarkan:
# https://panel.contoh.com/auth/google/callback
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
SUPERADMIN_EMAIL=kentukimeme@gmail.com
SESSION_COOKIE_SECURE=0
RATELIMIT_ENABLED=1
DATABASE_PATH=./database/kochengsdex.sqlite3
```

Jalankan:

```bash
python app.py
```

Buka <http://127.0.0.1:5000/>: pengunjung anonim melihat landing page publik
Kochengsdex, sedangkan pengguna yang sudah login diarahkan ke dashboard.
Halaman login langsung tersedia di `/login`.

### Membuat GitHub OAuth App

1. Buka **GitHub → Settings → Developer settings → OAuth Apps → New OAuth App**.
2. Homepage URL: `http://127.0.0.1:5000` (lokal) atau URL panel produksi.
3. Authorization callback URL: `http://127.0.0.1:5000/auth/github/callback`
   (produksi: `https://panel.contoh.com/auth/github/callback`).
4. Salin Client ID dan Client Secret ke `.env`.
5. Restart aplikasi.

Jika berada di balik reverse proxy, set `GITHUB_OAUTH_CALLBACK_URL` secara
eksplisit dan aktifkan `TRUST_PROXY=1`.

### Alternatif Personal Access Token

Pengguna dapat menyimpan PAT di **Settings** (disimpan terenkripsi, dipakai
sebelum OAuth token). Token harus milik akun yang sedang login.

- **Classic PAT**: scope `repo` dan `workflow`.
- **Fine-grained PAT**: akses ke repository yang dibuat/dikelola dengan izin
  Administration (write), Contents (write), Actions (write), Secrets (write),
  dan Workflows (write).

Cara termudah tetap login OAuth.

## Alur pemakaian

1. Login dengan GitHub.
2. Buka **Settings**:
   - simpan Tailscale auth key (buat di Tailscale Admin Console → Settings →
     Keys),
   - tentukan nama repository, visibilitas, username RDP, durasi sesi,
   - pilih generate password atau isi password manual (minimal 12 karakter).
3. Kembali ke **Dashboard** dan tekan **START RDP**.
4. Ikuti tahapan dan log di dashboard atau **Live Monitor**.
5. Setelah status **RDP aktif**, buka **Panduan koneksi** dan salin detail
   koneksi. Sambungkan perangkat ke tailnet yang sama, lalu jalankan:
   `mstsc /v:<IP>:3389`.
6. Tekan **STOP RDP** untuk menghentikan. Status berhenti hanya final setelah
   GitHub mengonfirmasi pembatalan workflow.

## API ringkas

Semua endpoint JSON memerlukan sesi login. Method non-GET memerlukan header
`X-CSRF-Token` (nilai dari `<meta name="csrf-token">`).

| Method | Path | Fungsi |
| --- | --- | --- |
| GET | `/api/status` | user, config, sesi terbaru, fase, aktivitas |
| GET | `/api/connection` | detail koneksi; `?reveal=1` untuk password (pemilik) |
| GET | `/api/logs` | log workflow yang sudah disaring |
| GET | `/api/repository` | overview repository + workflow runs |
| GET | `/api/sessions` | riwayat sesi |
| GET | `/api/activity` | activity log |
| POST | `/api/config` | simpan konfigurasi + kredensial |
| POST | `/api/config/delete` | hapus konfigurasi (opsional repository) |
| POST | `/api/validate/github` | uji token GitHub |
| POST | `/api/validate/tailscale` | uji format auth key |
| POST | `/api/start` | provisioning + dispatch workflow; body opsional `{duration_minutes, auto_run_enabled, persistent_enabled}` (durasi wajib preset, auto-run hanya 360) |
| POST | `/api/stop` | batalkan workflow, tunggu konfirmasi, matikan auto-run sesi |
| POST | `/api/restart` | stop terkonfirmasi lalu start baru (pilihan sesi sebelumnya dipertahankan bila body kosong) |
| POST | `/api/auto-run` | aktif/nonaktifkan auto-run sesi terakhir (hanya sesi 6 jam) |
| POST | `/api/rdp/preferences` | simpan preferensi durasi/auto-run halaman RDP untuk START berikutnya |
| GET/POST | `/api/backups`, `/api/backups/create`, `/api/backups/restore`, `/api/backups/delete` | kelola salinan arsip backup persistent-data di storage panel |
| POST | `/api/backups/preferences` | auto-backup backend: preset menit 5–1440 atau custom 1–10080 menit |
| GET | `/api/activity?level=&source=&q=` | activity log milik pengguna dengan filter |
| GET/POST | `/api/persistent` | status / aktif-nonaktifkan persistent storage (`?refresh=1` hitung ulang ukuran dari arsip panel) |
| POST | `/api/persistent/reset` | hapus permanen persistent data milik pengguna (body `{confirm: true}`) |
| POST | `/api/repository/sync` | unggah ulang file proyek |
| POST | `/api/auth/revoke-sessions` | logout semua sesi login lain |

Autentikasi tambahan: `GET /auth/google` + `/auth/google/callback` (Google
OAuth, opsional via `GOOGLE_CLIENT_ID/SECRET`). Pengguna Google wajib
menghubungkan GitHub di `/connect-github` (OAuth mode link pada callback
GitHub yang sama, atau PAT tervalidasi) sebelum fitur utama terbuka.
Dashboard admin khusus (role admin/superadmin) tersedia di `/admin`,
`/admin/users`, `/admin/admins` (khusus superadmin), dan `/admin/audit`.

## Pengujian

```bash
pip install -r requirements-dev.txt
python -m pytest
python -m ruff check .
python -m ruff format --check .
```

Tes menggunakan klien GitHub palsu; tidak membutuhkan token atau jaringan.
Yang diuji antara lain: OAuth/protected route, CSRF, validasi konfigurasi,
provisioning end-to-end, isolasi antar pengguna, password reveal, redaksi log,
STOP tanpa konfirmasi GitHub, restart, sinkronisasi, dan penghapusan repository.

## Deployment

Lihat [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) untuk Docker, Gunicorn, reverse
proxy, HTTPS, backup, dan migrasi PostgreSQL. Lihat
[docs/SECURITY.md](docs/SECURITY.md) untuk model keamanan dan batasan yang perlu
diketahui.

## Batasan penting

- Tailscale auth key **tidak dapat divalidasi penuh** tanpa memakainya untuk
  bergabung ke tailnet. Panel memeriksa format dan keterjangkauan server
  Tailscale; verifikasi sebenarnya terjadi saat runner bergabung.
- Sesi memakai runner GitHub-hosted. Kuota, ketersediaan runner, dan kebijakan
  GitHub Actions pengguna tetap berlaku.
- SQLite cocok untuk deployment kecil/single-node. Untuk banyak worker atau
  instance, gunakan PostgreSQL dan rate-limit storage Redis.
- Provisioning berjalan di background thread. Jika proses web dimatikan saat
  provisioning, sesi yang tertinggal akan ditandai gagal setelah 20 menit.
- Panel tidak menyimpan atau menampilkan password setelah sesi tidak aktif.
- Persistent storage menyimpan arsip zip di storage server panel (runner
  GitHub-hosted tidak memiliki disk persisten), bukan di repository GitHub.
  Snapshot dilakukan berkala (default tiap 5 menit) dan sekali lagi saat loop
  sesi berakhir wajar; penghentian mendadak (cancel/timeout job) dapat
  membatalkan snapshot terakhir, sehingga perubahan setelah snapshot berkala
  terakhir dapat hilang. Batas default 100 MB per pengguna (file di atas
  50 MB dilewati). Data pribadi, session bot, database, dan `.env` tetap di
  storage panel dan tidak pernah masuk commit.
- Durasi 6 jam dibatasi timeout job GitHub (360 menit sejak job mulai),
  termasuk waktu setup runner; masa aktif penuh dihitung sejak RDP siap
  dengan batas keras tersebut.
- Resource runner (CPU/RAM/disk) hanya tersedia sebagai snapshot berkala
  yang ditulis runner ke `metrics.json` di repository (dan `connection.json`
  saat sesi siap). Di luar sesi aktif Dashboard menampilkan kapasitas
  standar runner windows-latest dan pemakaian "—", bukan angka karangan.
  Ukuran persistent adalah cache arsip panel dan ukuran repository adalah
  cache dari GitHub API (`STORAGE_CACHE_REFRESH_MINUTES`, default 10 menit);
  bila pembacaan gagal, nilai terakhir beserta waktu pemeriksaannya dipertahankan.

## Lisensi dan atribusi

Proyek RDP asli dipertahankan di folder template `rdp/`. Panel web ini
mengotomasi penggunaan proyek tersebut per pengguna GitHub.
