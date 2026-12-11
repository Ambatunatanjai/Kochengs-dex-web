# Public VPS Gateway (FRP) — instalasi VPS

Komponen mode **Public VPS Gateway** pada VPS Ubuntu yang sama dengan panel:

| Komponen | Fungsi |
| --- | --- |
| `frps` v0.72.0 (`/usr/local/bin/frps`) | Server FRP, bind TCP 7000, TLS paksa, `allowPorts` 20000–20099 |
| `frps-tunnel-auth` (`/opt/frp/plugin/tunnel_auth.py`) | Plugin HTTP FRP di 127.0.0.1:9009; memeriksa token sesi + port + expiry terhadap tabel `gateway_tunnels` |
| `frpc` pada runner GitHub | Dibundel runtime oleh `rdp/scripts/setup.ps1`, meneruskan port publik sesi ke 127.0.0.1:3389 runner |

Konfigurasi: `/etc/frp/frps.toml`, token bersama: `/etc/frp/token`
(600, hanya user `frp`). Service berjalan sebagai user sistem `frp` dan
otomatis setelah reboot (`WantedBy=multi-user.target`), restart otomatis
bila gagal, dengan `MemoryMax` dibatasi mengingat VPS hanya ~1 GB RAM.

## Instalasi

```bash
sudo bash deploy/frp/install-frps.sh
```

Script mengunduh rilis resmi `fatedier/frp` v0.72.0, memverifikasi
SHA-256 dari `frp_sha256_checksums.txt`, membackup file lama
bertimestamp, membuat user sistem `frp`, membuat token bila belum ada
(tidak pernah dicetak), memasang unit systemd, dan menambahkan rule UFW
tanpa mengaktifkannya.

Salin token FRPS ke `.env` panel di VPS (tanpa menampilkannya):

```bash
grep -qxF "FRP_TOKEN=$(cat /etc/frp/token)" /var/www/kochengsdex/.env || \
  echo "FRP_TOKEN=$(cat /etc/frp/token)" >> /var/www/kochengsdex/.env
# lalu tambahkan juga:
# GATEWAY_PUBLIC_HOST=<IP publik VPS>
sudo systemctl restart kochengsdex
```

## Firewall & Azure NSG (wajib manual di Azure Portal)

Host VPS memakai UFW untuk membatasi layanan; VM Azure juga berada di
belakang Network Security Group (NSG) yang tidak dapat diubah dari SSH.

1. UFW (setelah rule allow ditambahkan script):

   ```bash
   sudo ufw allow 22/tcp
   sudo ufw allow 80/tcp
   sudo ufw allow 443/tcp
   sudo ufw allow 7000/tcp
   sudo ufw allow 20000:20099/tcp
   sudo ufw --force enable
   ```

   Verifikasi dari sesi SSH lain bahwa SSH dan panel (HTTPS) tetap bisa
   diakses sebelum menutup sesi.
2. Azure Portal → VM → Networking → Add inbound port rule:
   - TCP 7000 (FRPS bind), sumber `Any` (runner GitHub-hosted ber-IP dinamis).
   - TCP 20000–20099 (port publik sesi), sumber `Any`.

   Tanpa rule NSG ini, koneksi dari runner/pengguna akan timeout walau
   FRPS sehat — terverifikasi saat pengembangan: port 22/443 tembus,
   port FRP baru timeout sebelum NSG dibuka.

## Pemeriksaan operasional

```bash
systemctl status frps frps-tunnel-auth
journalctl -u frps -n 100 --no-pager
journalctl -u frps-tunnel-auth -n 50 --no-pager
ss -tlnp | grep -E '7000|7501|9009'
curl -s http://127.0.0.1:7501/healthz
free -h
```

Dashboard FRPS tidak diaktifkan (tidak mengekspos panel admin); metrics
hanya di loopback 7501. Log tunnel tidak mencatat token apa pun.

## Pencabutan / rollback

```bash
sudo systemctl disable --now frps frps-tunnel-auth
# kembalikan .env panel tanpa GATEWAY_PUBLIC_HOST/FRP_TOKEN untuk
# menonaktifkan pilihan gateway, lalu restart panel.
```
