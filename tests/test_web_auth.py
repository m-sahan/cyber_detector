import pytest

pytest.importorskip("flask")

from cyber_detector.web.auth import (  # noqa: E402
    LoginGuard,
    UserStore,
    hash_password,
    normalize_ip,
    verify_password,
)
from tests.conftest import make_app, sign_in  # noqa: E402

COST = 16  # tiny scrypt cost, tests only


# ------------------------------------------------------------------ passwords
def test_hash_is_salted_and_verifiable():
    a = hash_password("secret", n=COST)
    b = hash_password("secret", n=COST)
    assert a != b  # fresh salt each time
    assert a.startswith("scrypt$")
    assert verify_password("secret", a)
    assert not verify_password("Secret", a)


@pytest.mark.parametrize("bad", ["", "plain", "md5$1$2$3$aa$bb", "scrypt$x$8$1$zz$zz"])
def test_malformed_hash_fails_closed(bad):
    assert verify_password("anything", bad) is False


# ------------------------------------------------------------------ user store
def test_user_store_authenticates_case_insensitively():
    store = UserStore(cost=COST)
    store.add("Admin", "pw", "admin")
    assert store.authenticate("admin", "pw").role == "admin"
    assert store.authenticate("  ADMIN ", "pw") is not None
    assert store.authenticate("admin", "nope") is None
    assert store.authenticate("ghost", "pw") is None
    assert len(store) == 1


def test_user_store_validates_input():
    store = UserStore(cost=COST)
    with pytest.raises(ValueError):
        store.add("", "pw", "admin")
    with pytest.raises(ValueError):
        store.add("bob", "pw", "root")
    store.add("bob", "pw", "analyst")
    with pytest.raises(ValueError):
        store.add("BOB", "pw", "analyst")


def test_overlong_password_is_rejected():
    store = UserStore(cost=COST)
    store.add("bob", "pw", "analyst")
    assert store.authenticate("bob", "x" * 10_000) is None


# ------------------------------------------------------------------ login guard
class FakeClock:
    def __init__(self):
        self.now = 1_000.0

    def __call__(self):
        return self.now


def test_guard_locks_after_max_failures_and_unlocks_later():
    clock = FakeClock()
    seen = []
    guard = LoginGuard(3, 60.0, 300.0, clock, on_alert=lambda a, t: seen.append((a, t)))
    assert guard.record_failure("10.0.0.5") is False
    assert guard.record_failure("10.0.0.5") is False
    assert guard.retry_after("10.0.0.5") == 0
    assert guard.record_failure("10.0.0.5") is True  # third failure trips it
    assert 0 < guard.retry_after("10.0.0.5") <= 300
    assert seen and seen[0][0].attack_type == "BRUTE_FORCE"
    assert guard.retry_after("10.0.0.6") == 0  # other IPs unaffected
    clock.now += 301
    assert guard.retry_after("10.0.0.5") == 0


def test_guard_forgets_failures_outside_the_window():
    clock = FakeClock()
    guard = LoginGuard(3, 60.0, 300.0, clock)
    guard.record_failure("10.0.0.5")
    guard.record_failure("10.0.0.5")
    clock.now += 120
    assert guard.record_failure("10.0.0.5") is False


def test_normalize_ip():
    assert normalize_ip("192.168.1.9") == "192.168.1.9"
    assert normalize_ip("::1") == "127.0.0.1"
    assert normalize_ip("2001:db8::1") == "0.0.0.0"
    assert normalize_ip(None) == "0.0.0.0"


# ------------------------------------------------------------------ routes: the gate
def test_signed_out_page_redirects_to_login_with_next(anon):
    resp = anon.get("/")
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_signed_out_api_gets_401_json(anon):
    for path in ("/api/status", "/api/alerts"):
        resp = anon.get(path)
        assert resp.status_code == 401
        assert resp.get_json()["error"]


def test_health_login_and_static_are_public(anon):
    assert anon.get("/health").status_code == 200
    assert anon.get("/login").status_code == 200
    assert anon.get("/static/css/app.css").status_code == 200


def test_responses_are_not_cached(client):
    assert client.get("/").headers["Cache-Control"] == "no-store"
    assert client.get("/api/status").headers["Cache-Control"] == "no-store"


def test_unknown_path_is_404_even_when_signed_out(anon):
    assert anon.get("/no-such-page").status_code == 404


# ------------------------------------------------------------------ routes: login
def _login(client, username, password, **extra):
    client.get("/login")  # creates the session and its CSRF token
    with client.session_transaction() as sess:
        token = sess["csrf"]
    data = {"username": username, "password": password, "csrf_token": token, **extra}
    return client.post("/login", data=data)


def test_login_success_redirects_and_opens_dashboard(anon):
    resp = _login(anon, "admin", "admin-pass")
    assert resp.status_code == 302
    assert resp.headers["Location"] == "/"
    assert anon.get("/").status_code == 200
    assert anon.get("/api/status").status_code == 200


def test_login_page_redirects_when_already_signed_in(client):
    assert client.get("/login").status_code == 302


def test_wrong_password_and_unknown_user_look_identical(anon):
    wrong = _login(anon, "admin", "bad")
    unknown = _login(anon, "ghost", "bad")
    assert wrong.status_code == unknown.status_code == 401
    assert "Invalid username or password." in wrong.get_data(as_text=True)
    assert "Invalid username or password." in unknown.get_data(as_text=True)
    assert anon.get("/api/status").status_code == 401


def test_login_without_csrf_token_is_rejected(anon):
    anon.get("/login")
    resp = anon.post("/login", data={"username": "admin", "password": "admin-pass"})
    assert resp.status_code == 400
    assert anon.get("/api/status").status_code == 401


def test_login_ignores_open_redirects(anon):
    resp = _login(anon, "admin", "admin-pass", next="https://evil.example/")
    assert resp.headers["Location"] == "/"


@pytest.mark.parametrize("target", ["//evil.example", "/\\evil.example", "javascript:alert(1)"])
def test_login_rejects_tricky_redirect_targets(anon, target):
    resp = _login(anon, "admin", "admin-pass", next=target)
    assert resp.headers["Location"] == "/"


def test_login_follows_safe_next(anon):
    resp = _login(anon, "admin", "admin-pass", next="/api/status")
    assert resp.headers["Location"] == "/api/status"


def test_login_replaces_the_session_id_contents(anon):
    anon.get("/login")
    with anon.session_transaction() as sess:
        sess["planted"] = "attacker-value"
    _login(anon, "admin", "admin-pass")
    with anon.session_transaction() as sess:
        assert "planted" not in sess
        assert sess["user"] == "admin"


def test_logout_needs_post_and_csrf(client):
    assert client.get("/logout").status_code == 405
    assert client.post("/logout").status_code == 400
    resp = client.post("/logout", data={"csrf_token": "test-csrf-token"})
    assert resp.status_code == 302
    assert client.get("/api/status").status_code == 401


def test_removed_user_loses_access():
    app = make_app()
    c = app.test_client()
    sign_in(c, "ghost")  # a session naming a user that does not exist
    assert c.get("/api/status").status_code == 401


def test_session_cookie_is_hardened(anon):
    resp = _login(anon, "admin", "admin-pass")
    cookie = resp.headers.get("Set-Cookie", "")
    assert "cyber_session=" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


# ------------------------------------------------------------------ brute force on /login
def test_repeated_failures_lock_the_ip_with_429():
    app = make_app(LOGIN_MAX_FAILURES=3)
    c = app.test_client()
    assert _login(c, "admin", "x").status_code == 401
    assert _login(c, "admin", "x").status_code == 401
    locked = _login(c, "admin", "x")
    assert locked.status_code == 429
    assert int(locked.headers["Retry-After"]) > 0
    # even the correct password is refused while locked
    assert _login(c, "admin", "admin-pass").status_code == 429


def test_lockout_shows_up_as_a_live_alert():
    app = make_app(LOGIN_MAX_FAILURES=2)
    c = app.test_client()
    _login(c, "admin", "x")
    _login(c, "admin", "x")  # trips the guard
    other = app.test_client()
    sign_in(other, "analyst")
    alerts = other.get("/api/alerts").get_json()
    live = [a for a in alerts if a["live"]]
    assert live and live[0]["type"] == "BRUTE_FORCE"
    assert live[0]["wall_time"] > 0


# ------------------------------------------------------------------ roles
def test_role_required_blocks_wrong_role():
    from flask import jsonify

    from cyber_detector.web.views_auth import role_required

    app = make_app()

    @app.get("/api/admin-only")
    @role_required("admin")
    def admin_only():
        return jsonify(ok=True)

    admin, analyst = app.test_client(), app.test_client()
    sign_in(admin, "admin")
    sign_in(analyst, "analyst")
    assert admin.get("/api/admin-only").status_code == 200
    assert analyst.get("/api/admin-only").status_code == 403
