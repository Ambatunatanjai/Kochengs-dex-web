-- Dual mode RDP: Tailscale (default lama) dan Public VPS Gateway (FRP).
-- Semua perubahan aditif dan kompatibel dengan data lama: sesi/config
-- lama mendapat mode 'tailscale' secara default dan perilaku lama persis.

ALTER TABLE rdp_configs ADD COLUMN preferred_connection_mode TEXT NOT NULL DEFAULT 'tailscale';

ALTER TABLE rdp_sessions ADD COLUMN connection_mode TEXT NOT NULL DEFAULT 'tailscale';
ALTER TABLE rdp_sessions ADD COLUMN gateway_port INTEGER;
ALTER TABLE rdp_sessions ADD COLUMN gateway_tunnel_id TEXT;
ALTER TABLE rdp_sessions ADD COLUMN gateway_status TEXT NOT NULL DEFAULT 'none';
ALTER TABLE rdp_sessions ADD COLUMN gateway_error TEXT;

-- Satu baris alokasi per sesi gateway. Port publik unik per sesi aktif
-- dijaga partial unique index di bawah (port boleh dipakai ulang hanya
-- setelah alokasi lama berstatus released).
CREATE TABLE IF NOT EXISTS gateway_tunnels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tunnel_id TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id INTEGER NOT NULL UNIQUE REFERENCES rdp_sessions(id) ON DELETE CASCADE,
    gateway_port INTEGER NOT NULL,
    proxy_name TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    token_ciphertext TEXT,
    status TEXT NOT NULL DEFAULT 'allocated' CHECK (status IN ('allocated', 'active', 'released')),
    allocated_at TEXT NOT NULL,
    expires_at TEXT,
    released_at TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_gateway_tunnels_port_active
    ON gateway_tunnels(gateway_port)
    WHERE status IN ('allocated', 'active');

CREATE INDEX IF NOT EXISTS idx_gateway_tunnels_user
    ON gateway_tunnels(user_id, id DESC);

CREATE INDEX IF NOT EXISTS idx_gateway_tunnels_session
    ON gateway_tunnels(session_id);
