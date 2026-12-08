"""JSON endpoints. Routes talk to the service layer, never to the engine."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from cyber_detector.web.services import DetectionService

bp = Blueprint("api", __name__, url_prefix="/api")


def get_service() -> DetectionService:
    return current_app.extensions["detection"]


@bp.get("/status")
def status():
    # ?top=5 and similar: how many top talkers to return (clamped to 1-50)
    top = min(max(request.args.get("top", 10, type=int), 1), 50)
    return jsonify(get_service().snapshot(top=top))


@bp.get("/alerts")
def alerts():
    # ?after=17 returns only alerts numbered above 17. An invalid value falls back
    # to -1, which means "everything".
    after = request.args.get("after", -1, type=int)
    return jsonify(get_service().alerts_since(after))
