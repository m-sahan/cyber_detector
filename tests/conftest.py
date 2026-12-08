"""Shared fixtures for the web tests.

Password hashing uses a tiny scrypt cost here so the suite stays fast; the real cost
is only a config default.
"""

import pytest

pytest.importorskip("flask")

from cyber_detector.web import create_app  # noqa: E402

TEST_USERS = {
    "admin": {"password": "admin-pass", "role": "admin"},
    "analyst": {"password": "analyst-pass", "role": "analyst"},
}


def make_app(**overrides):
    config = {"TESTING": True, "USERS": TEST_USERS, "PASSWORD_COST": 16}
    config.update(overrides)
    return create_app(config)


def sign_in(client, username: str = "admin") -> str:
    """Puts a signed-in session into the test client and returns its CSRF token."""
    with client.session_transaction() as sess:
        sess["user"] = username
        sess["csrf"] = "test-csrf-token"
    return "test-csrf-token"


@pytest.fixture
def app():
    return make_app()


@pytest.fixture
def anon(app):
    """A client with no session."""
    return app.test_client()


@pytest.fixture
def client(app):
    """A signed-in admin client."""
    c = app.test_client()
    sign_in(c)
    return c
