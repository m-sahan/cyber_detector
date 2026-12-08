"""Login and logout, plus the gate that keeps everything else behind a session."""

from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from typing import Any
from urllib.parse import urlsplit

from flask import (
    Blueprint,
    Flask,
    current_app,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from cyber_detector.web.auth import LoginGuard, UserStore, csrf_token, normalize_ip, valid_csrf

bp = Blueprint("auth", __name__)

# Reachable without a session. Everything else needs one.
PUBLIC_ENDPOINTS = {"auth.login", "pages.health", "static"}
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def safe_next(target: str | None) -> str:
    """Only same-site paths are allowed as a post-login destination.

    Without this check, /login?next=https://evil.example would send a freshly
    logged-in user to another site (an "open redirect")."""
    if not target:
        return url_for("pages.index")
    parts = urlsplit(target)
    if parts.scheme or parts.netloc or not target.startswith("/") or target.startswith("//"):
        return url_for("pages.index")
    if "\\" in target:
        return url_for("pages.index")
    return target


# ---------------------------------------------------------------------- decorators
def role_required(*roles: str) -> Callable:
    """Restricts a route to the given roles. Signed-out users never reach it, because
    the gate already redirected them; this answers 403 for the wrong role."""

    def decorator(view: Callable) -> Callable:
        @wraps(view)
        def wrapper(*args: Any, **kwargs: Any):
            user = getattr(g, "user", None)
            if user is None or user.role not in roles:
                if request.path.startswith("/api/"):
                    return jsonify(error="forbidden"), 403
                return render_template("error.html", code=403, message="Forbidden"), 403
            return view(*args, **kwargs)

        return wrapper

    return decorator


# ---------------------------------------------------------------------- views
def _users() -> UserStore:
    return current_app.extensions["users"]


def _guard() -> LoginGuard:
    return current_app.extensions["login_guard"]


def _render_login(error: str | None, status: int, username: str = "", wait: int = 0):
    response = render_template(
        "login.html",
        error=error,
        username=username,
        next=request.values.get("next", ""),
    )
    headers = {"Retry-After": str(wait)} if wait else {}
    return response, status, headers


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if g.user is not None:
            return redirect(url_for("pages.index"))
        return _render_login(None, 200)

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    ip = normalize_ip(request.remote_addr)

    wait = _guard().retry_after(ip)
    if wait:
        message = f"Too many failed attempts. Try again in {wait} seconds."
        return _render_login(message, 429, username, wait)

    user = _users().authenticate(username, password)
    if user is None:
        if _guard().record_failure(ip):
            wait = _guard().retry_after(ip)
            message = f"Too many failed attempts. Try again in {wait} seconds."
            return _render_login(message, 429, username, wait)
        # One message for "no such user" and "wrong password": it must not reveal
        # which usernames exist.
        return _render_login("Invalid username or password.", 401, username)

    # A fresh session on login prevents session fixation (an attacker planting a
    # known session id before the victim signs in).
    session.clear()
    session["user"] = user.username
    session.permanent = True
    return redirect(safe_next(request.values.get("next")))


@bp.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))


# ---------------------------------------------------------------------- gate
def install(app: Flask) -> None:
    """Registers the auth blueprint, the template helpers and the request gate."""
    app.register_blueprint(bp)
    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def gate():
        # Who is calling? Looked up on every request, so a removed user loses access.
        username = session.get("user")
        g.user = _users().get(username) if username else None
        if username and g.user is None:
            session.clear()

        # Every state-changing request must carry the CSRF token, signed in or not.
        if request.method in UNSAFE_METHODS:
            submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            if not valid_csrf(submitted):
                return render_template("error.html", code=400, message="Bad request"), 400

        if request.endpoint is None or request.endpoint in PUBLIC_ENDPOINTS:
            return None
        if g.user is None:
            if request.path.startswith("/api/"):
                return jsonify(error="authentication required"), 401
            return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))
        return None

    @app.after_request
    def no_store(response):
        # Signed-in pages must not be served from the browser cache after logout.
        if request.endpoint not in {"static", None}:
            response.headers["Cache-Control"] = "no-store"
        return response


__all__ = ["bp", "install", "role_required", "safe_next"]
