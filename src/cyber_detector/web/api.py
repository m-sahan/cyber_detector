"""JSON endpoints. Routes talk to the service layer, never to the engine."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from cyber_detector.web.catalog import ATTACK_CATALOG
from cyber_detector.web.services import DetectionService
from cyber_detector.web.simulator import SCENARIOS, build_attack
from cyber_detector.web.tools import Toolbox
from cyber_detector.web.views_auth import role_required

MAX_INJECTED_EVENTS = 5_000  # stops the simulator from growing the stream without bound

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


@bp.post("/simulate")
@role_required("admin")
def simulate():
    """Admin only: starts a synthetic attack a moment ahead of the replay clock."""
    body = request.get_json(silent=True) or {}
    kind = body.get("attack")
    if kind not in SCENARIOS:
        return jsonify(error=f"attack must be one of {list(SCENARIOS)}"), 400
    service = get_service()
    if service.injected >= MAX_INJECTED_EVENTS:
        return jsonify(error="simulator limit reached for this server run"), 429
    # Begin one tick ahead, so none of the events is already in the past.
    events = build_attack(kind, start=service.clock() + service.step)
    added = service.inject(events)
    label = next(c["label"] for c in ATTACK_CATALOG if c["key"] == kind)
    return jsonify(attack=kind, label=label, events=added), 202


def get_toolbox() -> Toolbox:
    return current_app.extensions["toolbox"]


@bp.get("/tools/ip")
def tools_ip():
    try:
        return jsonify(get_toolbox().lookup_ip(request.args.get("ip", "")))
    except ValueError:
        return jsonify(error="Enter an IPv4 address such as 203.0.113.66"), 400


@bp.get("/tools/blacklist")
def tools_blacklist():
    return jsonify(get_toolbox().blacklist())


@bp.post("/tools/scan")
def tools_scan():
    body = request.get_json(silent=True) or {}
    text = body.get("payload", "")
    if not isinstance(text, str):
        return jsonify(error="payload must be text"), 400
    try:
        return jsonify(get_toolbox().scan_payload(text))
    except ValueError as exc:
        return jsonify(error=str(exc)), 413
