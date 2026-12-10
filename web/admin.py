"""Admin dashboard: overview, manajemen user/admin, ban/unban, audit log.

Semua otorisasi diperiksa di backend pada setiap endpoint dan pada
fungsi layanan. Role efektif mengikuti security.user_role():
SUPERADMIN hanya dari email akun tetap (config), ADMIN dari kolom role.
"""

from __future__ import annotations

import functools
from datetime import timedelta
from typing import Any, Callable

from flask import (
    Blueprint,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from . import db, security
from .extensions import limiter

bp = Blueprint("admin", __name__)
PAGE_SIZE = 20


class AdminError(Exception):
    """Pesan kegagalan tindakan admin yang aman ditampilkan ke pengguna."""


# ---------------------------------------------------------------------------
# Helper role & audit
# ---------------------------------------------------------------------------
def _actor_role() -> str | None:
    return security.user_role(g.get("user"))


def _is_admin(user=None) -> bool:
    role = security.user_role(user if user is not None else g.get("user"))
    return role in {"admin", "superadmin"}


def _is_superadmin(user=None) -> bool:
    return security.user_role(user if user is not None else g.get("user")) == "superadmin"


def _target_role(user_row) -> str:
    return security.user_role(user_row) or "user"


def record_admin_audit(
    actor,
    action: str,
    target_user_id: int | None,
    target_label: str = "",
    detail: str = "",
    success: bool = True,
) -> None:
    actor_id = int(actor["id"]) if actor is not None else None
    actor_label = ""
    if actor is not None:
        actor_label = str(actor["email"] or actor["login"] or actor_id)
    try:
        db.execute(
            "INSERT INTO admin_audit_logs (actor_id, actor_label, action, target_user_id, target_label, detail, success, ip, user_agent, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                actor_id,
                actor_label[:200],
                action[:120],
                target_user_id,
                target_label[:200],
                detail[:1000],
                1 if success else 0,
                security.client_ip(),
                (request.user_agent.string or "")[:300] if request else "",
                db.iso(),
            ),
        )
    except Exception:  # pragma: no cover - audit tidak boleh memutus tindakan
        current_app.logger.exception("Gagal menulis admin audit log")


def admin_required(view: Callable) -> Callable:
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "Sesi login tidak valid."}), 401
            return redirect(url_for("auth.login", next=request.full_path))
        if not _is_admin():
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "Akses admin ditolak."}), 403
            return render_template("errors/403.html"), 403
        return view(*args, **kwargs)

    return wrapped


def superadmin_required(view: Callable) -> Callable:
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            return redirect(url_for("auth.login", next=request.full_path))
        if not _is_superadmin():
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "Khusus SUPERADMIN."}), 403
            return render_template("errors/403.html"), 403
        return view(*args, **kwargs)

    return wrapped


# ---------------------------------------------------------------------------
# Layanan tindakan (dipakai route + diuji langsung)
# ---------------------------------------------------------------------------
def _get_user(user_id: int):
    return db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))


def _label(user_row) -> str:
    if user_row is None:
        return ""
    return str(user_row["email"] or user_row["login"] or user_row["id"])


def ban_user(actor, target_id: int, reason: str) -> None:
    if not _is_admin(actor):
        raise AdminError("Hanya admin yang dapat melakukan ban.")
    target = _get_user(target_id)
    if target is None:
        raise AdminError("Pengguna tidak ditemukan.")
    if _target_role(target) == "superadmin":
        raise AdminError("SUPERADMIN tidak dapat dibanned.")
    if int(target["id"]) == int(actor["id"]):
        raise AdminError("Anda tidak dapat mem-ban akun sendiri.")
    if _target_role(target) == "admin" and not _is_superadmin(actor):
        raise AdminError("ADMIN hanya dapat mem-ban pengguna biasa. Akun admin hanya dapat ditangani SUPERADMIN.")
    reason = (reason or "").strip()
    if not reason:
        raise AdminError("Alasan ban wajib diisi.")
    now = db.iso()
    db.execute(
        "UPDATE users SET status = 'banned', banned_at = ?, ban_reason = ?, banned_by = ? WHERE id = ?",
        (now, reason[:500], int(actor["id"]), target_id),
    )
    # Cabut semua sesi aktif target sekarang juga.
    db.execute(
        "UPDATE auth_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
        (now, target_id),
    )
    record_admin_audit(actor, "user_banned", target_id, _label(target), f"Alasan: {reason[:300]}", True)


def unban_user(actor, target_id: int) -> None:
    if not _is_admin(actor):
        raise AdminError("Hanya admin yang dapat melakukan unban.")
    target = _get_user(target_id)
    if target is None:
        raise AdminError("Pengguna tidak ditemukan.")
    if _target_role(target) == "superadmin":
        raise AdminError("SUPERADMIN tidak dapat diubah statusnya oleh admin.")
    if _target_role(target) == "admin" and not _is_superadmin(actor):
        raise AdminError("ADMIN hanya dapat melakukan unban pengguna biasa.")
    db.execute("UPDATE users SET status = 'active' WHERE id = ?", (target_id,))
    record_admin_audit(actor, "user_unbanned", target_id, _label(target), "Status dikembalikan aktif.", True)


def promote_to_admin(actor, target_id: int) -> None:
    if not _is_superadmin(actor):
        raise AdminError("Hanya SUPERADMIN yang boleh menambah admin.")
    target = _get_user(target_id)
    if target is None:
        raise AdminError("Pengguna tidak ditemukan.")
    role = _target_role(target)
    if role == "superadmin":
        raise AdminError("SUPERADMIN tidak dapat diubah rolenya.")
    if role == "admin":
        raise AdminError("Pengguna tersebut sudah menjadi admin.")
    db.execute("UPDATE users SET role = 'admin' WHERE id = ?", (target_id,))
    record_admin_audit(actor, "admin_added", target_id, _label(target), "Role diubah menjadi admin.", True)


def remove_admin(actor, target_id: int) -> None:
    if not _is_superadmin(actor):
        raise AdminError("Hanya SUPERADMIN yang boleh menghapus admin.")
    target = _get_user(target_id)
    if target is None:
        raise AdminError("Pengguna tidak ditemukan.")
    if _target_role(target) == "superadmin":
        raise AdminError("SUPERADMIN tidak dapat dihapus atau diturunkan rolenya.")
    if int(target["id"]) == int(actor["id"]):
        raise AdminError("Anda tidak dapat menghapus role sendiri lewat halaman ini.")
    if _target_role(target) != "admin":
        raise AdminError("Pengguna tersebut bukan admin.")
    db.execute("UPDATE users SET role = 'user' WHERE id = ?", (target_id,))
    record_admin_audit(actor, "admin_removed", target_id, _label(target), "Role admin dicabut menjadi user.", True)


def get_announcement() -> str:
    try:
        row = db.query_one("SELECT value FROM app_settings WHERE key = 'announcement'")
    except Exception:
        return ""
    return str(row["value"] or "") if row else ""


def set_announcement(actor, text: str) -> None:
    if not _is_admin(actor):
        raise AdminError("Hanya admin yang dapat mengubah pengumuman.")
    value = (text or "").strip()[:300]
    db.execute(
        "INSERT INTO app_settings (key, value, updated_by, updated_at) VALUES ('announcement', ?, ?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
        (value, int(actor["id"]), db.iso()),
    )
    record_admin_audit(actor, "announcement_updated", None, "", f"Pengumuman diperbarui ({len(value)} karakter).", True)


# ---------------------------------------------------------------------------
# Halaman
# ---------------------------------------------------------------------------
@bp.get("/admin")
@admin_required
def dashboard():
    def count(sql, params=()):
        row = db.query_one(sql, params)
        return int(row["n"]) if row else 0

    total_users = count("SELECT COUNT(*) AS n FROM users")
    banned_users = count("SELECT COUNT(*) AS n FROM users WHERE status = 'banned'")
    admins = count("SELECT COUNT(*) AS n FROM users WHERE role = 'admin'")
    # Superadmin dihitung dari email tetap (role efektif), bukan kolom saja.
    superadmins = count(
        "SELECT COUNT(*) AS n FROM users WHERE lower(email) = ?",
        (str(current_app.config.get("SUPERADMIN_EMAIL", "")).lower(),),
    )
    new_7d = count("SELECT COUNT(*) AS n FROM users WHERE created_at >= ?", (db.iso(db.utcnow() - timedelta(days=7)),))
    new_30d = count("SELECT COUNT(*) AS n FROM users WHERE created_at >= ?", (db.iso(db.utcnow() - timedelta(days=30)),))
    active_sessions = count("SELECT COUNT(*) AS n FROM auth_sessions WHERE revoked_at IS NULL AND expires_at > ?", (db.iso(),))
    active_rdp = count(
        "SELECT COUNT(*) AS n FROM rdp_sessions WHERE status IN ('provisioning','cancelling','queued','requested','pending','in_progress','waiting')"
    )
    google_without_github = count(
        "SELECT COUNT(*) AS n FROM users WHERE auth_method = 'google' AND NOT EXISTS "
        "(SELECT 1 FROM credentials c WHERE c.user_id = users.id AND c.kind IN ('github_oauth','github_pat'))"
    )
    reg_rows = db.query_all(
        "SELECT date(created_at) AS day, COUNT(*) AS n FROM users "
        "WHERE created_at >= date('now', '-13 days') GROUP BY day ORDER BY day"
    )
    # Isi 14 hari terakhir secara eksplisit dari data aktual (nol bila tidak ada).
    by_day = {str(row["day"]): int(row["n"]) for row in reg_rows}
    registrations = []
    today = db.utcnow().date()
    for offset in range(13, -1, -1):
        day = today - timedelta(days=offset)
        registrations.append({"day": day.isoformat(), "n": by_day.get(day.isoformat(), 0)})
    max_reg = max([r["n"] for r in registrations] + [1])
    recent_activity = db.query_all(
        "SELECT a.id, a.level, a.source, a.message, a.created_at, u.login AS user_login "
        "FROM activity_logs a LEFT JOIN users u ON u.id = a.user_id ORDER BY a.id DESC LIMIT 10"
    )
    recent_admin = db.query_all(
        "SELECT * FROM admin_audit_logs ORDER BY id DESC LIMIT 10"
    )
    return render_template(
        "admin/dashboard.html",
        stats={
            "total_users": total_users,
            "active_users": total_users - banned_users,
            "banned_users": banned_users,
            "admins": admins,
            "superadmins": superadmins,
            "new_7d": new_7d,
            "new_30d": new_30d,
            "active_sessions": active_sessions,
            "active_rdp": active_rdp,
            "google_without_github": google_without_github,
        },
        registrations=registrations,
        max_reg=max_reg,
        recent_activity=recent_activity,
        recent_admin=recent_admin,
        announcement=get_announcement(),
        active_page="admin",
    )


@bp.post("/admin/announcement")
@admin_required
@limiter.limit("10 per minute")
def announcement_save():
    try:
        set_announcement(g.user, str(request.form.get("announcement", "")))
        flash("Pengumuman diperbarui.", "success")
    except AdminError as exc:
        flash(str(exc), "error")
    return redirect(url_for("admin.dashboard"))


def _user_listing() -> tuple[list[Any], int, int, dict[str, str]]:
    q = str(request.args.get("q", "") or "").strip()
    status = str(request.args.get("status", "") or "")
    role = str(request.args.get("role", "") or "")
    try:
        page = max(1, int(request.args.get("page", 1)))
    except (TypeError, ValueError):
        page = 1
    clauses: list[str] = []
    params: list[Any] = []
    if q:
        like = f"%{q}%"
        clauses.append("(login LIKE ? OR name LIKE ? OR email LIKE ? OR CAST(id AS TEXT) = ?)")
        params.extend([like, like, like, q])
    if status in {"active", "banned"}:
        clauses.append("status = ?")
        params.append(status)
    if role in {"user", "admin", "superadmin"}:
        if role == "superadmin":
            clauses.append("lower(email) = ?")
            params.append(str(current_app.config.get("SUPERADMIN_EMAIL", "")).lower())
        else:
            clauses.append("role = ?")
            params.append(role)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    total_row = db.query_one(f"SELECT COUNT(*) AS n FROM users {where}", params)
    total = int(total_row["n"]) if total_row else 0
    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    page = min(page, pages)
    rows = db.query_all(
        f"SELECT u.*, EXISTS (SELECT 1 FROM credentials c WHERE c.user_id = u.id AND c.kind IN ('github_oauth','github_pat')) AS github_connected "
        f"FROM users u {where} ORDER BY u.id DESC LIMIT ? OFFSET ?",
        (*params, PAGE_SIZE, (page - 1) * PAGE_SIZE),
    )
    return rows, total, pages, {"q": q, "status": status, "role": role, "page": str(page)}


@bp.get("/admin/users")
@admin_required
def users():
    rows, total, pages, filters = _user_listing()
    enriched = []
    for row in rows:
        item = dict(row)
        item["effective_role"] = _target_role(row)
        enriched.append(item)
    return render_template(
        "admin/users.html",
        users=enriched,
        total=total,
        pages=pages,
        page=int(filters["page"]),
        filters=filters,
        active_page="admin",
    )


@bp.get("/admin/users/<int:user_id>")
@admin_required
def user_detail(user_id: int):
    row = _get_user(user_id)
    if row is None:
        return render_template("errors/404.html"), 404
    creds = db.query_all(
        "SELECT kind, metadata, validated_at FROM credentials WHERE user_id = ? AND kind IN ('github_oauth','github_pat')",
        (user_id,),
    )
    activity = db.query_all(
        "SELECT * FROM activity_logs WHERE user_id = ? ORDER BY id DESC LIMIT 15", (user_id,)
    )
    audit = db.query_all(
        "SELECT * FROM admin_audit_logs WHERE target_user_id = ? ORDER BY id DESC LIMIT 20", (user_id,)
    )
    banned_by = None
    if row["banned_by"]:
        banned_by = _get_user(int(row["banned_by"]))
    return render_template(
        "admin/user_detail.html",
        target=dict(row),
        target_role=_target_role(row),
        creds_kinds=[c["kind"] for c in creds],
        activity=activity,
        audit=audit,
        banned_by_label=_label(banned_by) if banned_by else "",
        viewer_role=_actor_role(),
        active_page="admin",
    )


@bp.post("/admin/users/<int:user_id>/ban")
@admin_required
@limiter.limit("10 per minute")
def user_ban(user_id: int):
    try:
        ban_user(g.user, user_id, str(request.form.get("reason", "")))
        flash("Pengguna berhasil dibanned. Semua sesinya telah dicabut.", "success")
    except AdminError as exc:
        record_admin_audit(g.user, "user_ban_failed", user_id, "", str(exc)[:300], False)
        flash(str(exc), "error")
    return redirect(url_for("admin.user_detail", user_id=user_id))


@bp.post("/admin/users/<int:user_id>/unban")
@admin_required
@limiter.limit("10 per minute")
def user_unban(user_id: int):
    try:
        unban_user(g.user, user_id)
        flash("Pengguna berhasil di-unban dan dapat login kembali.", "success")
    except AdminError as exc:
        record_admin_audit(g.user, "user_unban_failed", user_id, "", str(exc)[:300], False)
        flash(str(exc), "error")
    return redirect(url_for("admin.user_detail", user_id=user_id))


@bp.get("/admin/admins")
@admin_required
def admins():
    rows = db.query_all(
        "SELECT u.*, EXISTS (SELECT 1 FROM credentials c WHERE c.user_id = u.id AND c.kind IN ('github_oauth','github_pat')) AS github_connected "
        "FROM users u WHERE u.role = 'admin' OR lower(u.email) = ? ORDER BY u.id",
        (str(current_app.config.get("SUPERADMIN_EMAIL", "")).lower(),),
    )
    enriched = []
    for row in rows:
        item = dict(row)
        item["effective_role"] = _target_role(row)
        enriched.append(item)
    return render_template(
        "admin/admins.html",
        admins=enriched,
        is_superadmin=_is_superadmin(),
        active_page="admin",
    )


@bp.post("/admin/admins/add")
@superadmin_required
@limiter.limit("10 per minute")
def admin_add():
    email = str(request.form.get("email", "") or "").strip().lower()
    if not email:
        flash("Email pengguna wajib diisi.", "error")
        return redirect(url_for("admin.admins"))
    target = db.query_one("SELECT * FROM users WHERE lower(email) = ?", (email,))
    if target is None:
        record_admin_audit(g.user, "admin_add_failed", None, email, "Email tidak terdaftar.", False)
        flash("Pengguna dengan email tersebut belum terdaftar. Pengguna harus login sekali terlebih dahulu.", "error")
        return redirect(url_for("admin.admins"))
    try:
        promote_to_admin(g.user, int(target["id"]))
        flash(f"{_label(target)} sekarang menjadi ADMIN.", "success")
    except AdminError as exc:
        flash(str(exc), "error")
    return redirect(url_for("admin.admins"))


@bp.post("/admin/admins/<int:user_id>/remove")
@superadmin_required
@limiter.limit("10 per minute")
def admin_remove(user_id: int):
    try:
        remove_admin(g.user, user_id)
        flash("Admin berhasil dihapus (role dikembalikan menjadi user).", "success")
    except AdminError as exc:
        record_admin_audit(g.user, "admin_remove_failed", user_id, "", str(exc)[:300], False)
        flash(str(exc), "error")
    return redirect(url_for("admin.admins"))


@bp.get("/admin/audit")
@admin_required
def audit():
    try:
        page = max(1, int(request.args.get("page", 1)))
    except (TypeError, ValueError):
        page = 1
    total_row = db.query_one("SELECT COUNT(*) AS n FROM admin_audit_logs")
    total = int(total_row["n"]) if total_row else 0
    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    page = min(page, pages)
    rows = db.query_all(
        "SELECT * FROM admin_audit_logs ORDER BY id DESC LIMIT ? OFFSET ?",
        (PAGE_SIZE, (page - 1) * PAGE_SIZE),
    )
    return render_template(
        "admin/audit.html", rows=rows, total=total, pages=pages, page=page, active_page="admin"
    )
