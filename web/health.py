"""Health check sederhana untuk load balancer / monitoring."""

from __future__ import annotations

from flask import Blueprint, jsonify

from . import db

bp = Blueprint("health", __name__)


@bp.get("/healthz")
def health():
    try:
        db.get_db().execute("SELECT 1").fetchone()
        return jsonify({"status": "ok"}), 200
    except Exception:
        return jsonify({"status": "error"}), 503
