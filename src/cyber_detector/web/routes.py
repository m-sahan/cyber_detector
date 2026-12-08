"""Sayfa yolları. Şimdilik yalnızca iskelet: ana sayfa ve sağlık kontrolü."""

from __future__ import annotations

from flask import Blueprint, jsonify, render_template

import cyber_detector

bp = Blueprint("pages", __name__)


@bp.get("/")
def index() -> str:
    return render_template("index.html", version=cyber_detector.__version__)


@bp.get("/health")
def health():
    """Sunucunun ayakta olduğunu söyler (izleme ve testler için)."""
    return jsonify(status="ok", version=cyber_detector.__version__)
