#!/usr/bin/env bash
# Instalasi FRPS + plugin otorisasi tunnel pada VPS Ubuntu (x86_64).
# Idempotent: file existing dibackup bertimestamp sebelum ditimpa,
# token tidak pernah dibuat ulang bila sudah ada dan tidak pernah dicetak.
# Jalankan sebagai root:  sudo bash install-frps.sh
set -eu

FRP_VERSION="${FRP_VERSION:-0.72.0}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ARCH="$(uname -m)"
if [ "$ARCH" != "x86_64" ]; then
  echo "Unsupported architecture: $ARCH (script ini untuk amd64)" >&2
  exit 1
fi

backup_if_exists() {
  if [ -e "$1" ]; then
    cp -a "$1" "$1.bak.$(date +%Y%m%d%H%M%S)"
    echo "backup: $1.bak.*"
  fi
}

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "== Download FRP v${FRP_VERSION} (checksum resmi) =="
TARBALL="frp_${FRP_VERSION}_linux_amd64.tar.gz"
curl -fsSL -o "$WORK/$TARBALL" \
  "https://github.com/fatedier/frp/releases/download/v${FRP_VERSION}/$TARBALL"
curl -fsSL -o "$WORK/frp_sha256_checksums.txt" \
  "https://github.com/fatedier/frp/releases/download/v${FRP_VERSION}/frp_sha256_checksums.txt"
grep "  $TARBALL\$" "$WORK/frp_sha256_checksums.txt" | sed "s#$TARBALL#$WORK/$TARBALL#" | sha256sum -c -
tar -xzf "$WORK/$TARBALL" -C "$WORK"
SRC="$WORK/frp_${FRP_VERSION}_linux_amd64"

echo "== Install binary =="
for bin in frps frpc; do
  if [ -e "/usr/local/bin/$bin" ] && ! cmp -s "$SRC/$bin" "/usr/local/bin/$bin"; then
    backup_if_exists "/usr/local/bin/$bin"
  fi
  install -m 0755 "$SRC/$bin" "/usr/local/bin/$bin"
done
"/usr/local/bin/frps" --version

echo "== System user frp =="
if ! id frp >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin frp
fi

echo "== Config + token (token tidak dicetak) =="
install -d -o root -g frp -m 0750 /etc/frp
if [ ! -s /etc/frp/token ]; then
  umask 077
  openssl rand -hex 32 | tr -d '\n' > /etc/frp/token
  umask 022
  echo "token FRPS baru dibuat di /etc/frp/token"
fi
chown frp:frp /etc/frp/token
chmod 0600 /etc/frp/token
backup_if_exists /etc/frp/frps.toml
install -o root -g frp -m 0640 "$SCRIPT_DIR/frps.toml" /etc/frp/frps.toml

echo "== Plugin tunnel-auth =="
install -d -o root -g kochengsdex -m 0750 /opt/frp/plugin 2>/dev/null || install -d -m 0755 /opt/frp/plugin
backup_if_exists /opt/frp/plugin/tunnel_auth.py
install -m 0644 "$SCRIPT_DIR/tunnel_auth.py" /opt/frp/plugin/tunnel_auth.py

echo "== systemd =="
backup_if_exists /etc/systemd/system/frps.service
backup_if_exists /etc/systemd/system/frps-tunnel-auth.service
install -m 0644 "$SCRIPT_DIR/frps.service" /etc/systemd/system/frps.service
install -m 0644 "$SCRIPT_DIR/frps-tunnel-auth.service" /etc/systemd/system/frps-tunnel-auth.service
systemctl daemon-reload
systemctl enable frps-tunnel-auth.service frps.service >/dev/null 2>&1 || true
systemctl restart frps-tunnel-auth.service
sleep 1
systemctl restart frps.service
sleep 1
systemctl --no-pager --full status frps-tunnel-auth.service frps.service | sed -n '1,40p'
ss -tlnp | grep -E '7000|20099|9009|7501' || ss -tlnp

echo "== UFW rules (tidak mengaktifkan firewall) =="
if command -v ufw >/dev/null 2>&1; then
  ufw allow 22/tcp comment 'Kochengsdex SSH' >/dev/null || true
  ufw allow 80/tcp comment 'Kochengsdex HTTP' >/dev/null || true
  ufw allow 443/tcp comment 'Kochengsdex HTTPS' >/dev/null || true
  ufw allow 7000/tcp comment 'Kochengsdex FRPS bind' >/dev/null || true
  ufw allow 20000:20099/tcp comment 'Kochengsdex FRP RDP gateway' >/dev/null || true
  ufw status verbose || true
  echo "CATATAN: ufw belum diaktifkan script ini. Aktifkan hanya setelah rule di atas benar, lalu verifikasi SSH dari sesi lain."
else
  echo "ufw tidak ditemukan; tidak ada perubahan firewall."
fi

echo "SELESAI. Token panel (FRP_TOKEN di .env panel) harus sama dengan /etc/frp/token."
echo "Azure: NSG WAJIB membuka inbound TCP 7000 dan 20000-20099 bila belum terbuka."
