"""Page routes."""

from __future__ import annotations

from flask import Blueprint, jsonify, render_template

import cyber_detector
from cyber_detector.web.catalog import ATTACK_CATALOG

bp = Blueprint("pages", __name__)


@bp.get("/")
def index() -> str:
    return render_template("index.html", catalog=ATTACK_CATALOG)


@bp.get("/tools")
def tools() -> str:
    return render_template("tools.html")


@bp.get("/health")
def health():
    """Reports that the server is up (for monitoring and tests)."""
    return jsonify(status="ok", version=cyber_detector.__version__)
