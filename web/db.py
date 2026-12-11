"""Lapisan database SQLite.

Struktur sengaja dibuat sederhana agar mudah dimigrasikan ke PostgreSQL:
- semua akses data lewat helper di modul ini,
- tidak ada SQL yang tersebar di template,
- timestamp selalu UTC ISO-8601.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from flask import current_app, g


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(moment: datetime | None = None) -> str:
    moment = moment or utcnow()
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def days_from_now(days: int) -> str:
    return iso(utcnow() + timedelta(days=days))


# ---------------------------------------------------------------------------
# Zona waktu tampilan (WIB / Asia-jakarta)
# ---------------------------------------------------------------------------
# Penyimpanan dan perhitungan internal SELALU UTC absolut. Konversi ke zona
# tampilan hanya terjadi di lapisan presentasi (format_display / filter
# human_dt / Intl frontend), sehingga tidak ada offset ganda dan scheduler
# backend tidak bergantung timezone mesin server.
_MONTHS_ID = [
    "Januari",
    "Februari",
    "Maret",
    "April",
    "Mei",
    "Juni",
    "Juli",
    "Agustus",
    "September",
    "Oktober",
    "November",
    "Desember",
]
_display_tz_cache: dict[str, Any] = {}


def display_tz():
    """Timezone tampilan (default Asia/Jakarta dari config aplikasi).

    Memakai zoneinfo bila tersedia (paket tzdata); fallback offset tetap
    UTC+7 bernama WIB — Asia/Jakarta tidak mengenal DST sehingga hasilnya
    identik untuk seluruh tanggal modern.
    """
    try:
        from flask import current_app

        name = str(current_app.config.get("DISPLAY_TIMEZONE", "Asia/Jakarta") or "Asia/Jakarta")
    except Exception:
        name = "Asia/Jakarta"
    if name in _display_tz_cache:
        return _display_tz_cache[name]
    tz = None
    try:
        from zoneinfo import ZoneInfo

        tz = ZoneInfo(name)
    except Exception:
        tz = timezone(timedelta(hours=7), "WIB") if name == "Asia/Jakarta" else timezone.utc
    _display_tz_cache[name] = tz
    return tz


def to_display(value: str | datetime | None) -> datetime | None:
    """Ubah timestamp tersimpan (UTC ISO) ke datetime berzona tampilan."""
    parsed = parse_iso(value) if isinstance(value, str) else value
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(display_tz())


def format_display(value: str | datetime | None) -> str:
    """Format tampilan standar sistem, mis. '11 Desember 2026, 16.30 WIB'."""
    if not value:
        return "—"
    converted = to_display(value)
    if converted is None:
        return str(value)
    label = converted.tzname() or "WIB"
    return (
        f"{converted.day} {_MONTHS_ID[converted.month - 1]} {converted.year}, "
        f"{converted.hour:02d}.{converted.minute:02d} {label}"
    )


def connect(path: str | Path) -> sqlite3.Connection:
    """Membuka koneksi SQLite baru (dipakai juga oleh worker thread)."""

    db_path = Path(path).expanduser()
    if not db_path.is_absolute():
        # Jangkar relatif ke root proyek, bukan cwd proses (lihat config.py).
        db_path = Path(__file__).resolve().parent.parent / db_path
    db_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(db_path), timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute("PRAGMA busy_timeout = 5000")
    return connection


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE_PATH"])
    return g.db


def close_db(exception: BaseException | None = None) -> None:
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def init_app(app) -> None:
    app.teardown_appcontext(close_db)


def query_one(sql: str, params: Iterable[Any] = ()) -> sqlite3.Row | None:
    return get_db().execute(sql, tuple(params)).fetchone()


def query_all(sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
    return get_db().execute(sql, tuple(params)).fetchall()


def execute(sql: str, params: Iterable[Any] = (), commit: bool = True) -> sqlite3.Cursor:
    cursor = get_db().execute(sql, tuple(params))
    if commit:
        get_db().commit()
    return cursor


# ---------------------------------------------------------------------------
# Migrasi
# ---------------------------------------------------------------------------
def _split_statements(script: str) -> list[str]:
    """Memecah file SQL menjadi statement tanpa merusak string literal."""

    statements: list[str] = []
    buffer: list[str] = []
    index = 0
    length = len(script)
    in_single = False
    in_double = False
    in_line_comment = False

    while index < length:
        char = script[index]
        nxt = script[index + 1] if index + 1 < length else ""

        if in_line_comment:
            if char == "\n":
                in_line_comment = False
                buffer.append(char)
            index += 1
            continue

        if not in_single and not in_double and char == "-" and nxt == "-":
            in_line_comment = True
            index += 2
            continue

        if char == "'" and not in_double:
            in_single = not in_single
        elif char == '"' and not in_single:
            in_double = not in_double

        if char == ";" and not in_single and not in_double:
            statement = "".join(buffer).strip()
            if statement:
                statements.append(statement)
            buffer = []
        else:
            buffer.append(char)
        index += 1

    trailing = "".join(buffer).strip()
    if trailing:
        statements.append(trailing)
    return statements


def migrate(app) -> list[str]:
    """Menjalankan migrasi yang belum diterapkan. Mengembalikan versi baru."""

    migrations_dir = Path(app.config["MIGRATIONS_DIR"])
    path = Path(app.config["DATABASE_PATH"])
    connection = connect(path)
    applied_now: list[str] = []
    try:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version TEXT PRIMARY KEY,
                applied_at TEXT NOT NULL
            )
            """
        )
        connection.commit()

        files = sorted(migrations_dir.glob("*.sql"))
        for migration_file in files:
            version = migration_file.stem
            connection.execute("BEGIN IMMEDIATE")
            try:
                already = connection.execute("SELECT 1 FROM schema_migrations WHERE version = ?", (version,)).fetchone()
                if already:
                    connection.rollback()
                    continue
                for statement in _split_statements(migration_file.read_text(encoding="utf-8")):
                    connection.execute(statement)
                connection.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (version, iso()),
                )
                connection.commit()
                applied_now.append(version)
            except Exception:
                connection.rollback()
                raise
    finally:
        connection.close()
    return applied_now


# ---------------------------------------------------------------------------
# Helper logging
# ---------------------------------------------------------------------------
def add_activity(user_id: int, message: str, level: str = "info", source: str = "system") -> None:
    level = level if level in {"info", "success", "warning", "error"} else "info"
    execute(
        "INSERT INTO activity_logs (user_id, level, source, message, created_at) VALUES (?, ?, ?, ?, ?)",
        (user_id, level, source, message[:2000], iso()),
    )


def add_audit(
    user_id: int | None,
    action: str,
    detail: str = "",
    ip: str | None = None,
    user_agent: str | None = None,
) -> None:
    execute(
        "INSERT INTO audit_logs (user_id, action, detail, ip, user_agent, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (user_id, action[:120], detail[:500], ip, (user_agent or "")[:300], iso()),
    )
