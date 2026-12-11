"""Scheduler backend untuk kedaluwarsa sesi RDP dan auto-run.

Thread daemon di proses server (bukan timer browser): setiap interval,
scheduler menjalankan ``expire_due_sessions`` lalu ``run_auto_run_due``
dengan app context. Seluruh jadwal berasal dari database (expires_at,
auto_run_state, auto_run_next_at), sehingga:

- auto-run tetap berjalan setelah browser ditutup,
- jadwal pulih otomatis setelah aplikasi restart (tidak ada state di memori
  yang perlu dibangun ulang),
- multi-worker aman karena klaim pekerjaan memakai UPDATE atomik di DB.

Satu thread per DATABASE_PATH per proses; kegagalan satu tick tidak boleh
mematikan loop.
"""

from __future__ import annotations

import logging
import threading
import time

from . import rdp

logger = logging.getLogger(__name__)

_lock = threading.Lock()
_started_for: set[str] = set()


def tick(app) -> dict[str, list[int]]:
    """Satu kali pemeriksaan kedaluwarsa + auto-run dalam app context."""
    result: dict[str, list[int]] = {"expired": [], "started": []}
    with app.app_context():
        try:
            result["expired"] = rdp.expire_due_sessions()
        except Exception:
            logger.exception("rdp_scheduler: expire_due_sessions gagal")
        try:
            result["started"] = rdp.run_auto_run_due(app)
        except Exception:
            logger.exception("rdp_scheduler: run_auto_run_due gagal")
        try:
            # Ukuran persistent/repository diperbarui dari kondisi aktual
            # GitHub secara berkala (terbatas per batch); kegagalan hanya
            # mempertahankan nilai cache terakhir, tidak menghentikan tick.
            rdp.refresh_storage_caches()
        except Exception:
            logger.exception("rdp_scheduler: refresh_storage_caches gagal")
        try:
            # Backup otomatis (opt-in per pengguna) berjalan di backend:
            # tidak bergantung browser, dengan klaim DB anti-ganda.
            from . import backup as backup_service

            backup_service.maybe_auto_backups()
        except Exception:
            logger.exception("rdp_scheduler: maybe_auto_backups gagal")
    return result


def _loop(app, interval: float) -> None:
    # Tick pertama segera setelah start memulihkan jadwal yang tertunda
    # selama aplikasi mati (sesi kedaluwarsa saat server restart).
    while True:
        try:
            tick(app)
        except Exception:
            logger.exception("rdp_scheduler: tick gagal")
        time.sleep(max(1.0, float(interval)))


def start_scheduler(app) -> bool:
    """Mulai thread scheduler bila diaktifkan konfigurasi. Idempotent."""
    if not app.config.get("AUTO_RUN_SCHEDULER_ENABLED", True):
        return False
    try:
        interval = float(app.config.get("SCHEDULER_INTERVAL_SECONDS", 15) or 15)
    except (TypeError, ValueError):
        interval = 15.0
    key = str(app.config.get("DATABASE_PATH", ""))
    with _lock:
        if key in _started_for:
            return False
        _started_for.add(key)
    thread = threading.Thread(
        target=_loop,
        args=(app, interval),
        name="rdp-session-scheduler",
        daemon=True,
    )
    thread.start()
    logger.info("rdp_scheduler: thread penjadwal sesi dimulai (interval=%ss)", interval)
    return True
