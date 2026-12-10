# Deployment Guide

Panduan ini mencakup deployment produksi Kochengsdex Web Control Panel dengan
Docker (disarankan) atau Gunicorn di belakang reverse proxy.

## 1. Prasyarat produksi

- Domain HTTPS (mis. `panel.contoh.com`) dengan sertifikat TLS.
- GitHub OAuth App dengan callback:
  `https://panel.contoh.com/auth/github/callback`.
- Akses keluar HTTPS ke `api.github.com`, `github.com`,
  `controlplane.tailscale.com`, dan `pkgs.tailscale.com`.
- Python 3.11+ bila tidak memakai Docker.
- Untuk multi-instance: PostgreSQL dan Redis (lihat bagian akhir).

## 2. Environment produksi

Salin `.env.example` menjadi `.env` dan isi minimal:

```ini
APP_ENV=production
SECRET_KEY=<hasil generate, minimal 32 karakter>
ENCRYPTION_KEY=<kunci Fernet base64>
SESSION_COOKIE_SECURE=1
SESSION_HOURS=12
TRUST_PROXY=1
BEHIND_PROXY_COUNT=1
FORCE_HTTPS=1

GITHUB_CLIENT_ID=<client id>
GITHUB_CLIENT_SECRET=<client secret>
GITHUB_OAUTH_SCOPES=read:user user:email repo workflow
GITHUB_OAUTH_CALLBACK_URL=https://panel.contoh.com/auth/github/callback

DATABASE_PATH=/data/kochengsdex.sqlite3
RATELIMIT_ENABLED=1
RATELIMIT_STORAGE_URI=memory://
```

Catatan:

- `SECRET_KEY` dan `ENCRYPTION_KEY` **wajib berbeda** dari contoh dan harus
  disimpan sebagai secret deployment. Jangan commit `.env`.
- Mengganti `ENCRYPTION_KEY` setelah ada data akan membuat kredensial lama tidak
  dapat didekripsi. Lakukan re-enkripsi terencana bila perlu rotasi.
- `SESSION_COOKIE_SECURE=1` mewajibkan HTTPS. Jangan aktifkan saat mengakses
  panel lewat HTTP biasa.
- `FORCE_HTTPS=1` membuat URL eksternal memakai skema HTTPS; pastikan reverse
  proxy meneruskan header `X-Forwarded-Proto`.
- `TRUST_PROXY=1` hanya aktifkan jika aplikasi benar-benar berada di belakang
  reverse proxy tepercaya (dipakai untuk IP audit dan rate limit).

Validasi konfigurasi:

```bash
python -m flask --app wsgi:app check-config
```

## 3. Docker Compose (disarankan)

```bash
cp .env.example .env
# edit .env
docker compose up -d --build
docker compose logs -f kochengsdex
```

Konfigurasi yang disediakan:

- container berjalan sebagai user non-root,
- port hanya dipublikasikan ke `127.0.0.1:8000`,
- database disimpan di volume `kochengsdex-data`,
- health check memanggil `/healthz`,
- `DATABASE_PATH=/data/kochengsdex.sqlite3`.

Letakkan reverse proxy (Nginx/Caddy) di depan `127.0.0.1:8000`.

### Tanpa Docker (Gunicorn)

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

gunicorn -c gunicorn.conf.py wsgi:app
```

`gunicorn.conf.py` memakai `gthread` worker, bind `0.0.0.0:${PORT}` (default
8000), dan `forwarded_allow_ips=127.0.0.1`. Sesuaikan `FORWARDED_ALLOW_IPS`
dengan alamat reverse proxy Anda.

Di Windows, Gunicorn tidak tersedia. Gunakan Docker, WSL, atau proses server
WSGI lain yang mendukung Flask. `python app.py` adalah server development, bukan
server produksi.

## 4. Reverse proxy

### Nginx

```nginx
server {
    listen 443 ssl http2;
    server_name panel.contoh.com;

    ssl_certificate     /etc/letsencrypt/live/panel.contoh.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/panel.contoh.com/privkey.pem;

    client_max_body_size 1m;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 120s;
    }
}

server {
    listen 80;
    server_name panel.contoh.com;
    return 301 https://$host$request_uri;
}
```

### Caddy

```caddy
panel.contoh.com {
    reverse_proxy 127.0.0.1:8000
}
```

Caddy menangani TLS dan header `X-Forwarded-*` secara otomatis. Tetap set
`TRUST_PROXY=1` dan `GITHUB_OAUTH_CALLBACK_URL` eksplisit.

## 5. GitHub OAuth App

1. Buka **GitHub → Settings → Developer settings → OAuth Apps**.
2. Homepage URL: `https://panel.contoh.com`.
3. Authorization callback URL:
   `https://panel.contoh.com/auth/github/callback`.
4. Simpan Client ID/Secret ke secret manager deployment, bukan repository.
5. Login pertama kali dengan akun uji; pastikan scope `repo` dan `workflow`
   disetujui.

Jika pengguna memakai fine-grained PAT, pastikan izin repository yang dibuat
mencakup Administration, Contents, Actions, Secrets, dan Workflows (write).

## 6. Operasional

### Backup SQLite

SQLite memakai WAL. Backup yang aman:

```bash
docker compose exec kochengsdex python - <<'PY'
import sqlite3
src = sqlite3.connect('/data/kochengsdex.sqlite3')
dst = sqlite3.connect('/data/backup.sqlite3')
src.backup(dst)
dst.close(); src.close()
PY
```

Salin file backup keluar dari volume dan simpan di lokasi terenkripsi. Database
berisi ciphertext kredensial; `ENCRYPTION_KEY` tetap diperlukan untuk membukanya.

### Log dan audit

- Log aplikasi/proxy tidak boleh memuat body request berisi token/password.
  Panel tidak menulis nilai kredensial ke log.
- Audit log tersimpan di tabel `audit_logs` dan ditampilkan di halaman Settings.
- Log workflow GitHub disaring sebelum dikirim ke browser: pola token Tailscale,
  token GitHub, dan nilai kredensial pengguna diganti `[redacted]`.

### Restart dan sesi yatim

Provisioning berjalan di background thread. Jika proses web dimatikan saat
provisioning, sesi yang masih berstatus `provisioning` lebih dari 20 menit akan
ditandai gagal saat pengguna berikutnya menekan START. Pembatalan workflow tetap
dilakukan melalui GitHub Actions pada repository pengguna.

### Rate limiting

`memory://` hanya berlaku per proses. Dengan lebih dari satu worker/instance,
gunakan Redis:

```ini
RATELIMIT_STORAGE_URI=redis://127.0.0.1:6379/0
```

## 7. Multi-worker dan skala

Konfigurasi aman untuk deployment kecil:

- Satu instance aplikasi, beberapa thread/worker Gunicorn.
- SQLite pada volume lokal.
- Partial unique index mencegah dua sesi aktif per pengguna walau request
  ditangani worker berbeda.

Untuk skala lebih besar:

1. Pindahkan skema ke PostgreSQL. Semua SQL terpusat di `web/db.py`; ganti
   helper koneksi/`?` placeholder dengan driver PostgreSQL (mis. `psycopg`) dan
   pertahankan kolom/timestamp yang sama.
2. Gunakan Redis untuk rate limit dan cache status.
3. Pindahkan provisioning ke worker queue (mis. RQ/Celery) agar tidak bergantung
   pada siklus hidup proses web. Kontrak DB dan fungsi `rdp._provision` dapat
   dipakai ulang.
4. Jalankan minimal dua instance di belakang load balancer dengan health check
   `/healthz`.

## 8. Checklist go-live

- [ ] `SECRET_KEY` dan `ENCRYPTION_KEY` acak, disimpan di secret manager.
- [ ] `.env`, database, dan folder `.python*` tidak masuk git.
- [ ] HTTPS aktif, `SESSION_COOKIE_SECURE=1`, callback OAuth sesuai domain.
- [ ] `TRUST_PROXY` sesuai topologi.
- [ ] Port aplikasi tidak terbuka ke internet publik.
- [ ] Backup database terjadwal dan diuji restore.
- [ ] `python -m pytest`, `ruff check`, dan `ruff format --check` lulus.
- [ ] Login, START, STOP, dan REVEAL password diuji dengan akun uji.
- [ ] Logout/revoke session diuji.
