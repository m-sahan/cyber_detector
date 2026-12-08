import pytest

pytest.importorskip("flask")

from cyber_detector.web import create_app  # noqa: E402


@pytest.fixture
def client():
    app = create_app({"TESTING": True})
    return app.test_client()


def test_health_returns_ok_json(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "ok"


def test_index_renders_html(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert "Siber Saldırı" in resp.get_data(as_text=True)


def test_unknown_path_is_404(client):
    assert client.get("/yok-boyle-bir-sayfa").status_code == 404


def test_factory_returns_independent_apps():
    a = create_app({"TESTING": True})
    b = create_app({"TESTING": True})
    assert a is not b


def test_test_config_overrides_defaults():
    app = create_app({"SECRET_KEY": "sabit"})
    assert app.config["SECRET_KEY"] == "sabit"


def test_secret_key_is_random_when_not_configured(monkeypatch):
    monkeypatch.delenv("CYBER_SECRET_KEY", raising=False)
    assert create_app().config["SECRET_KEY"] != create_app().config["SECRET_KEY"]
