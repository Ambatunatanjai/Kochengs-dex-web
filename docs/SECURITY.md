# Security Model

Dokumen ini menjelaskan kontrol keamanan yang diterapkan, asumsi, dan batasan
yang harus diketahui operator.

## 1. Aset yang dilindungi

- OAuth access token GitHub dan personal access token.
- Tailscale auth key.
- Password akun RDP.
- Sesi login pengguna.
- Repositori dan workflow GitHub pengguna.
- Log workflow yang mungkin memuat kredensial.

## 2. Isolasi antar pengguna

Setiap record memiliki `user_id`:

- `credentials` unik per `(user_id, kind)`,
- `rdp_configs` unik per pengguna,
- `rdp_sessions`, `activity_logs`, dan `audit_logs` difilter berdasarkan
  pengguna yang login,
- repository selalu diambil dari token pengguna dan diverifikasi owner-nya
  harus sama dengan login GitHub yang sedang aktif.

Panel tidak menerima `user_id` dari browser. Semua route memakai `g.user` yang
berasal dari sesi server-side yang tervalidasi di database. Tidak ada endpoint
yang menerima ID pengguna lain sebagai parameter.

## 3. Penyimpanan kredensial

- Token GitHub OAuth, PAT, Tailscale auth key, dan password RDP dienkripsi
  dengan **Fernet** (AES-128-CBC + HMAC-SHA256) memakai `ENCRYPTION_KEY`.
- Kunci enkripsi hanya berada di environment server.
- Browser hanya menerima metadata (mis. “PAT tersimpan”), tidak pernah token
  atau ciphertext.
- Password RDP disalin ke snapshot `rdp_sessions.password_ciphertext` saat START,
  sehingga perubahan konfigurasi setelahnya tidak mengubah sesi yang berjalan.
- Password RDP tidak pernah ditulis ke repository, `connection.json`, log
  aplikasi, atau response API kecuali endpoint owner-only dengan `reveal=1`
  saat sesi benar-benar aktif.
- Tidak ada penggunaan `localStorage` atau `sessionStorage`.

Catatan operasional:

- Kompromi `ENCRYPTION_KEY` + database berarti kompromi seluruh kredensial.
  Simpan keduanya terpisah dan terbatas.
- Rotasi `ENCRYPTION_KEY` memerlukan dekripsi ulang seluruh data dengan kunci
  lama lalu enkripsi dengan kunci baru. Belum ada CLI rotasi otomatis.
- Hapus konfigurasi juga menghapus Tailscale key dan PAT, tetapi mempertahankan
  OAuth credential agar pengguna tetap login. Logout OAuth tidak mencabut token
  di sisi GitHub; cabut manual di GitHub bila perlu.

## 4. Sesi login dan CSRF

- Sesi login adalah cookie Flask bertanda tangan (`SECRET_KEY`) yang hanya
  berisi `sid` dan `user_id`; validitas dicek ke tabel `auth_sessions`.
- Cookie `HttpOnly`, `SameSite=Lax`, dan `Secure` bila
  `SESSION_COOKIE_SECURE=1`.
- Session fixation dicegah: `session.clear()` sebelum menyimpan sesi baru.
- Setiap sesi memiliki masa berlaku (`SESSION_HOURS`, default 12 jam) dan dapat
  dicabut. Pengguna dapat mencabut semua sesi lain dari Settings.
- Semua POST/PUT/PATCH/DELETE (kecuali endpoint publik OAuth/health) memerlukan
  token CSRF yang dibandingkan constant-time. API memakai header
  `X-CSRF-Token`; form memakai field `csrf_token`.
- OAuth memakai `state` acak yang disimpan di sesi dan dibandingkan
  constant-time. `next` dibatasi ke path internal untuk mencegah open redirect.

## 5. Header dan browser

Middleware menambahkan:

- `Content-Security-Policy`: default `self`, script/style `self`, tanpa inline
  script, `object-src 'none'`, `frame-ancestors 'none'`.
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy` membatasi kamera, mikrofon, geolokasi.
- `Cache-Control: no-store` untuk response terautentikasi dan API.
- HSTS bila cookie secure aktif.

Semua rendering dinamis memakai autoescape Jinja. JavaScript memakai
`textContent`/DOM API, bukan menyisipkan HTML dari server.

## 6. Rate limiting

Flask-Limiter membatasi endpoint sensitif:

- START/RESTART: 6 per menit,
- STOP: 20 per menit,
- validasi kredensial: 20 per menit,
- penyimpanan konfigurasi: 30 per menit,
- hapus konfigurasi: 5 per menit,
- status/log/connection: batas lebih longgar untuk polling.

`memory://` bersifat per proses. Untuk produksi multi-worker gunakan Redis.

## 7. Log workflow

- Log diunduh dari GitHub, dibaca sebagai ZIP, lalu dibersihkan sebelum dikirim.
- Pola `tskey-*`, `ghp_*`, `gho_*`, `ghu_*`, `ghs_*`, `ghr_*`, dan
  `github_pat_*` diganti `[redacted]`.
- Nilai persis dari Tailscale auth key, token GitHub, dan password RDP pengguna
  juga diganti `[redacted]`.
- Log dibatasi ukuran dan jumlah baris; cache singkat per run.

Redaksi adalah lapisan pertahanan tambahan, bukan jaminan absolut. GitHub sudah
menyamarkan secret Actions, tetapi jangan pernah mencetak kredensial secara
sengaja di workflow.

## 8. Kontrol GitHub

- Repository yang dibuat selalu privat secara default.
- Sebelum menimpa repository yang sudah ada, panel memeriksa marker
  `.kochengsdex.json`. Repository berisi file lain tanpa marker akan ditolak.
- Owner repository harus sama dengan akun yang login.
- Workflow permission diset ke `write` agar workflow dapat menulis
  `connection.json` dan mengelola sesi.
- Token/PAT pengguna harus memiliki akses yang sesuai; token milik akun lain
  ditolak saat disimpan.
- `connection.json` hanya dipercaya bila `run_id` cocok dengan sesi yang sedang
  dipantau, sehingga endpoint lama tidak dipakai ulang.
- URL unduhan file dari GitHub dibatasi ke host HTTPS
  `*.githubusercontent.com`; redirect ke host lain ditolak.

## 9. STOP dan status

- STOP memanggil endpoint cancel GitHub.
- Panel hanya mengembalikan `confirmed=true` setelah `GET /actions/runs/{id}`
  melaporkan `status=completed`.
- Bila GitHub belum mengonfirmasi, response berisi `confirmed=false` dan
  `active=true`; UI tidak mengklaim sesi berhenti.
- RESTART hanya melanjutkan bila STOP terkonfirmasi, lalu membuat sesi baru
  melalui `workflow_dispatch`.
- Status sesi selalu disegarkan dari GitHub dan tidak hanya mengandalkan state
  lokal.

## 10. Audit

Audit log mencatat login, logout, revoke session, validasi token, perubahan
konfigurasi, START/STOP/RESTART, sinkronisasi repository, penghapusan
konfigurasi, dan reveal password. Audit menyimpan aksi, detail singkat, IP, dan
user agent; tidak menyimpan nilai kredensial.

## 11. Validasi Tailscale

Tailscale tidak menyediakan endpoint publik untuk memvalidasi auth key tanpa
memakainya bergabung ke tailnet. Panel:

1. memeriksa prefiks `tskey-auth-` dan pola karakter,
2. menolak API key `tskey-api-*`,
3. memeriksa keterjangkauan control plane dan server paket Tailscale,
4. memverifikasi keanggotaan sebenarnya saat runner menjalankan
   `tailscale up` di workflow.

Karena itu, auth key yang formatnya valid tetapi sudah kedaluwarsa/dicabut baru
akan gagal saat sesi berjalan. Status workflow akan menunjukkan kegagalan
tersebut.

Keterjangkauan server Tailscale dari VPS bersifat informatif (`network_ok`):
kunci yang formatnya valid tetap dapat disimpan walaupun panel sedang tidak
dapat menjangkau control plane, supaya gangguan jaringan sesaat tidak
menggagalkan penyimpanan seluruh konfigurasi.

## 12. Batasan dan rekomendasi

- SQLite dan background thread cocok untuk single-node. Gunakan PostgreSQL,
  Redis, dan worker queue untuk skala besar.
- Panel tidak melakukan pemindaian malware terhadap file template; template
  berasal dari source code aplikasi yang di-deploy operator.
- Tidak ada 2FA aplikasi tambahan; keamanan login bergantung pada GitHub.
- Tidak ada enkripsi at-rest tingkat disk; gunakan enkripsi volume dan backup
  terenkripsi.
- Pastikan domain memakai HTTPS, cookie secure aktif, dan port aplikasi tidak
  terekspos langsung.
- Tinjau permission OAuth App dan PAT secara berkala; cabut token yang tidak
  digunakan.

## 13. Melaporkan masalah

Jangan membuka issue publik berisi token, password, auth key, atau URL sesi.
Hubungi operator panel secara privat dan sertakan langkah reproduksi tanpa
kredensial asli.
