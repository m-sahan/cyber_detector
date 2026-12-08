"""Attack simulator and tools page."""

import pytest

pytest.importorskip("flask")

from cyber_detector.web.simulator import SCENARIOS, build_attack  # noqa: E402
from cyber_detector.web.tools import MAX_PAYLOAD_CHARS, Toolbox  # noqa: E402
from tests.conftest import make_app, sign_in  # noqa: E402

CSRF = {"X-CSRF-Token": "test-csrf-token"}


def run(service, ticks=400):
    for _ in range(ticks):
        service.tick()


# ------------------------------------------------------------------ simulator
@pytest.mark.parametrize("kind", SCENARIOS)
def test_each_scenario_is_caught_by_its_detector(kind):
    app = make_app(DETECTION_EVENTS=300, DETECTION_SPEED=20.0)
    service = app.extensions["detection"]
    c = app.test_client()
    sign_in(c)
    before = len(service.alerts_since(-1))
    resp = c.post("/api/simulate", json={"attack": kind}, headers=CSRF)
    assert resp.status_code == 202
    assert resp.get_json()["events"] > 0
    run(service)
    new = service.alerts_since(before - 1)
    assert any(a["type"] == kind for a in new), f"{kind} not detected: {new}"


def test_repeating_an_attack_alerts_again():
    app = make_app(DETECTION_EVENTS=300)
    service = app.extensions["detection"]
    c = app.test_client()
    sign_in(c)
    for _ in range(2):
        c.post("/api/simulate", json={"attack": "BRUTE_FORCE"}, headers=CSRF)
        run(service, 120)
    brute = [a for a in service.alerts_since(-1) if a["type"] == "BRUTE_FORCE"]
    assert len({a["src_ip"] for a in brute}) >= 2  # a fresh attacker each time


def test_simulator_keeps_the_stream_ordered_and_counts_events():
    app = make_app(DETECTION_EVENTS=200)
    service = app.extensions["detection"]
    total = service.snapshot()["total"]
    added = service.inject(build_attack("PORT_SCAN", service.clock() + service.step, seed=1))
    assert service.snapshot()["total"] == total + added
    stamps = [e.timestamp for e in service._events]
    assert stamps == sorted(stamps)


def test_inject_reopens_a_finished_stream():
    app = make_app(DETECTION_EVENTS=50, DETECTION_SPEED=10_000.0)
    service = app.extensions["detection"]
    run(service, 5)
    assert service.snapshot()["finished"]
    service.inject(build_attack("FLOOD", service.clock() + service.step, seed=2))
    assert not service.snapshot()["finished"]


def test_simulator_rejects_unknown_attack_and_missing_csrf():
    app = make_app()
    c = app.test_client()
    sign_in(c)
    assert c.post("/api/simulate", json={"attack": "NOPE"}, headers=CSRF).status_code == 400
    assert c.post("/api/simulate", json={}, headers=CSRF).status_code == 400
    assert c.post("/api/simulate", json={"attack": "DDOS"}).status_code == 400  # no CSRF token


def test_simulator_is_admin_only():
    app = make_app()
    analyst = app.test_client()
    sign_in(analyst, "analyst")
    resp = analyst.post("/api/simulate", json={"attack": "DDOS"}, headers=CSRF)
    assert resp.status_code == 403
    anon = app.test_client()
    assert anon.post("/api/simulate", json={"attack": "DDOS"}).status_code in (400, 401)


def test_simulator_has_a_total_limit(monkeypatch):
    import cyber_detector.web.api as api

    monkeypatch.setattr(api, "MAX_INJECTED_EVENTS", 10)
    app = make_app(DETECTION_EVENTS=100)
    c = app.test_client()
    sign_in(c)
    assert c.post("/api/simulate", json={"attack": "PORT_SCAN"}, headers=CSRF).status_code == 202
    assert c.post("/api/simulate", json={"attack": "PORT_SCAN"}, headers=CSRF).status_code == 429


def test_simulator_panel_only_shown_to_admins():
    app = make_app()
    admin, analyst = app.test_client(), app.test_client()
    sign_in(admin, "admin")
    sign_in(analyst, "analyst")
    assert "sim-buttons" in admin.get("/").get_data(as_text=True)
    assert "sim-buttons" not in analyst.get("/").get_data(as_text=True)


def test_unknown_attack_kind_raises_in_builder():
    with pytest.raises(ValueError):
        build_attack("NOPE", 0.0)


# ------------------------------------------------------------------ tools
def test_ip_lookup_reports_which_structure_answered():
    box = Toolbox.build()
    exact = box.lookup_ip("203.0.113.66")
    assert exact["listed"] and exact["structure"] == "Hash table"
    net = box.lookup_ip(" 185.220.101.57 ")
    assert net["listed"] and net["block"] == "185.220.101.0/24"
    assert "trie" in net["structure"].lower()
    clean = box.lookup_ip("10.0.0.12")
    assert clean["listed"] is False


@pytest.mark.parametrize("bad", ["", "abc", "1.2.3", "300.1.1.1"])
def test_ip_lookup_rejects_bad_input(bad):
    with pytest.raises(ValueError):
        Toolbox.build().lookup_ip(bad)


def test_payload_scan_ignores_case_and_reports_positions():
    box = Toolbox.build()
    text = "/p?id=5 UnIoN SeLeCt x"
    result = box.scan_payload(text)
    assert not result["clean"]
    hit = result["matches"][0]
    assert hit["signature"] == "union select"
    assert text[hit["start"] : hit["end"]].lower() == "union select"


def test_payload_scan_clean_and_too_long():
    box = Toolbox.build()
    assert box.scan_payload("/products?page=2")["clean"] is True
    with pytest.raises(ValueError):
        box.scan_payload("x" * (MAX_PAYLOAD_CHARS + 1))


def test_tools_endpoints_need_a_session_and_validate(client, anon):
    assert client.get("/tools").status_code == 200
    assert client.get("/api/tools/ip?ip=203.0.113.66").get_json()["listed"] is True
    assert client.get("/api/tools/ip?ip=nope").status_code == 400
    assert client.get("/api/tools/blacklist").get_json()["subnets"]
    ok = client.post("/api/tools/scan", json={"payload": "../../etc/passwd"}, headers=CSRF)
    assert ok.get_json()["clean"] is False
    assert client.post("/api/tools/scan", json={"payload": 5}, headers=CSRF).status_code == 400
    big = client.post("/api/tools/scan", json={"payload": "a" * 5000}, headers=CSRF)
    assert big.status_code == 413
    assert client.post("/api/tools/scan", json={"payload": "x"}).status_code == 400  # CSRF
    assert anon.get("/tools").status_code == 302
    assert anon.get("/api/tools/ip?ip=1.2.3.4").status_code == 401
