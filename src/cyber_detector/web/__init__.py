"""Web interface (optional).

This package uses the core (ds, detect, engine); the core never imports it.
Install with: pip install -e ".[web]"
"""

from __future__ import annotations

import os
import secrets
import time
from collections.abc import Mapping
from datetime import timedelta
from typing import Any

from flask import Flask

from cyber_detector.generator import LogGenerator
from cyber_detector.web.auth import SCRYPT_N, LoginGuard, UserStore
from cyber_detector.web.services import DetectionService
from cyber_detector.web.tools import Toolbox


def create_app(test_config: Mapping[str, Any] | None = None) -> Flask:
    """Application factory.

    Why a factory? Every call builds an independent app. Tests start from a clean
    app, while the live server reads its settings from the environment. A global
    ``app`` object would let tests leak state into each other.
    """
    app = Flask(__name__)

    # The secret key signs the session cookie. It is never hard-coded: it comes from
    # the environment. If it is missing, a random key valid for the life of the
    # process is generated (sessions reset on restart, fine for development).
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("CYBER_SECRET_KEY") or secrets.token_hex(32),
        DETECTION_EVENTS=10_000,  # normal-traffic events (attacks are added on top)
        DETECTION_SEED=42,
        DETECTION_START=None,  # epoch seconds the log starts at; None means "now"
        DETECTION_SPEED=20.0,  # playback speed multiplier
        DETECTION_REFRESH=0.25,  # four ticks per second
        DETECTION_AUTOSTART=False,  # `serve` turns this on; tests leave it off
        # Accounts: {"name": {"password": "...", "role": "admin" | "analyst"}}.
        # None means "build the two default accounts from the environment".
        USERS=None,
        PASSWORD_COST=SCRYPT_N,  # scrypt cost; tests lower it to stay fast
        LOGIN_MAX_FAILURES=5,
        LOGIN_WINDOW_SEC=60.0,
        LOGIN_LOCK_SEC=300.0,
        # Session cookie hardening. Secure stays off because the dev server speaks plain
        # HTTP on localhost; set it to True behind HTTPS.
        SESSION_COOKIE_NAME="cyber_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=False,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    )
    if test_config is not None:
        app.config.update(test_config)

    # The traffic is synthetic, but its timeline starts at the moment the server starts,
    # so dates and clock times on screen match the real calendar.
    start = app.config["DETECTION_START"]
    if start is None:
        start = time.time()
    generator = LogGenerator(seed=app.config["DETECTION_SEED"], start_time=start)
    events = generator.generate(app.config["DETECTION_EVENTS"])
    service = DetectionService(
        events,
        speed=app.config["DETECTION_SPEED"],
        refresh_sec=app.config["DETECTION_REFRESH"],
    )
    # Flask's extension registry: routes reach the service through
    # current_app.extensions["detection"], so no global variable is needed.
    app.extensions["detection"] = service
    if app.config["DETECTION_AUTOSTART"]:
        service.start()

    # --- accounts and the login guard
    users = UserStore(cost=app.config["PASSWORD_COST"])
    accounts = app.config["USERS"] or default_accounts()
    for name, info in accounts.items():
        users.add(name, info["password"], info["role"])
    app.extensions["users"] = users
    app.extensions["toolbox"] = Toolbox.build()
    app.extensions["login_guard"] = LoginGuard(
        max_failures=app.config["LOGIN_MAX_FAILURES"],
        window_sec=app.config["LOGIN_WINDOW_SEC"],
        lock_sec=app.config["LOGIN_LOCK_SEC"],
        on_alert=service.record_live_alert,
    )

    from cyber_detector.web import api, routes, views_auth

    app.register_blueprint(routes.bp)
    app.register_blueprint(api.bp)
    views_auth.install(app)  # registers /login, /logout and the request gate
    return app


def default_accounts() -> dict[str, dict[str, str]]:
    """The two built-in accounts. Passwords come from the environment so that no
    credential is ever committed to the repository; if they are missing, random ones
    are used (and nobody can sign in, which is the safe failure)."""
    return {
        "admin": {
            "password": os.environ.get("CYBER_ADMIN_PASSWORD") or secrets.token_urlsafe(16),
            "role": "admin",
        },
        "analyst": {
            "password": os.environ.get("CYBER_ANALYST_PASSWORD") or secrets.token_urlsafe(16),
            "role": "analyst",
        },
    }
