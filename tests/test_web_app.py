import time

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
    assert "cyberattack" in resp.get_data(as_text=True).lower()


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


def test_status_endpoint_returns_snapshot(client):
    resp = client.get("/api/status")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["processed"] == 0  # the engine does not start in test mode
    assert data["running"] is False
    assert data["total"] > 0


def test_autostart_starts_background_thread():
    app = create_app({"DETECTION_AUTOSTART": True, "DETECTION_EVENTS": 200})
    service = app.extensions["detection"]
    try:
        assert service.running
    finally:
        service.stop()


def test_dashboard_embeds_catalog_and_script(client):
    html = client.get("/").get_data(as_text=True)
    assert 'id="catalog"' in html
    assert "js/dashboard.js" in html
    assert "MALICIOUS_PAYLOAD" in html  # inside the catalog JSON


def test_alerts_endpoint_is_empty_before_any_tick(client):
    assert client.get("/api/alerts").get_json() == []


def test_alerts_endpoint_returns_new_alerts_after_ticks():
    app = create_app({"TESTING": True, "DETECTION_EVENTS": 2_000, "DETECTION_SPEED": 1000.0})
    service = app.extensions["detection"]
    for _ in range(1_000):
        service.tick()
    client = app.test_client()
    everything = client.get("/api/alerts").get_json()
    assert everything and everything[0]["id"] == 0
    last = everything[-1]["id"]
    assert client.get(f"/api/alerts?after={last}").get_json() == []
    # an invalid value falls back to "everything"
    assert client.get("/api/alerts?after=abc").get_json() == everything


def test_status_top_parameter_is_clamped(client):
    assert len(client.get("/api/status?top=3").get_json()["top_talkers"]) == 0  # no events yet
    assert client.get("/api/status?top=-5").status_code == 200
    assert client.get("/api/status?top=9999").status_code == 200


def test_log_starts_at_the_configured_time():
    start = 1_800_000_000.0
    app = create_app({"TESTING": True, "DETECTION_EVENTS": 100, "DETECTION_START": start})
    data = app.test_client().get("/api/status").get_json()
    assert start <= data["start_time"] <= start + 600  # first event lands inside the log window


def test_log_starts_now_by_default():
    before = time.time()
    app = create_app({"TESTING": True, "DETECTION_EVENTS": 100})
    data = app.test_client().get("/api/status").get_json()
    assert before <= data["start_time"] <= time.time() + 600


def test_status_reports_replay_speed():
    app = create_app({"TESTING": True, "DETECTION_SPEED": 40.0})
    assert app.test_client().get("/api/status").get_json()["speed"] == pytest.approx(40.0)
