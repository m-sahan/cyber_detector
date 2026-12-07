import pytest

from cyber_detector.detect.ip_tracker import IPTracker
from cyber_detector.detect.sliding_window import (
    BruteForceDetector,
    FloodDetector,
    SlidingWindowCounter,
)
from cyber_detector.event import Event
from cyber_detector.generator import ATTACKER_IPS, LogGenerator


def ssh(ts: float, src: str = "1.2.3.4", status: str = "FAIL") -> Event:
    return Event(ts, src, "10.0.1.20", 22, "SSH", "", status)


# ------------------------------------------------------- SlidingWindowCounter
def test_counter_drops_old_events():
    c = SlidingWindowCounter(window_sec=10)
    assert c.add("ip", 0) == 1
    assert c.add("ip", 5) == 2
    assert c.add("ip", 10) == 2  # t=0 artık pencere dışında (10 - 10 = 0)
    assert c.add("ip", 30) == 1


def test_counter_keys_are_independent():
    c = SlidingWindowCounter(window_sec=10)
    c.add("a", 0)
    c.add("a", 1)
    c.add("b", 1)
    assert c.count("a") == 2
    assert c.count("b") == 1
    assert c.count("unknown") == 0


def test_counter_rejects_bad_window():
    with pytest.raises(ValueError):
        SlidingWindowCounter(0)


# ---------------------------------------------------------- BruteForceDetector
def test_brute_force_triggers_once_above_threshold():
    det = BruteForceDetector(window_sec=60, max_fails=10)
    alerts = []
    for i in range(30):
        alerts += det.process(ssh(float(i)))
    assert len(alerts) == 1  # cooldown: 30 deneme, tek alarm
    assert alerts[0].attack_type == "BRUTE_FORCE"
    assert alerts[0].src_ip == "1.2.3.4"
    assert alerts[0].timestamp == 10.0  # 11. başarısız denemede


def test_brute_force_ignores_slow_attempts():
    det = BruteForceDetector(window_sec=60, max_fails=10)
    alerts = []
    for i in range(30):  # her 10 sn'de bir: pencerede en fazla 6
        alerts += det.process(ssh(i * 10.0))
    assert alerts == []


def test_brute_force_ignores_successful_logins():
    det = BruteForceDetector(window_sec=60, max_fails=10)
    alerts = []
    for i in range(50):
        alerts += det.process(ssh(float(i), status="OK"))
    assert alerts == []


# ---------------------------------------------------------------- FloodDetector
def test_flood_detector():
    det = FloodDetector(window_sec=1, max_requests=100)
    alerts = []
    for i in range(150):  # 1 saniyede 150 istek
        alerts += det.process(Event(i / 150, "5.5.5.5", "10.0.1.10", 80, "HTTP", "/", "OK"))
    assert len(alerts) == 1
    assert alerts[0].attack_type == "FLOOD"


# ------------------------------------------------------------------- IPTracker
def test_ip_tracker_counts():
    tracker = IPTracker()
    tracker.update(ssh(1.0, status="OK"))
    tracker.update(ssh(2.0, status="FAIL"))
    stats = tracker.update(ssh(3.0, status="FAIL"))
    assert stats.requests == 3
    assert stats.fails == 2
    assert stats.first_seen == 1.0 and stats.last_seen == 3.0
    assert stats.fail_ratio == pytest.approx(2 / 3)
    assert len(tracker) == 1


# ------------------------------------------------------ end-to-end on real data
def test_detects_injected_brute_force_without_false_positives():
    """Üretilen veride: saldırganı yakala, normal kullanıcılara alarm verme."""
    events = LogGenerator(seed=42).generate(10_000)
    det = BruteForceDetector()
    flagged = {a.src_ip for e in events for a in det.process(e)}
    assert flagged == {ATTACKER_IPS["BRUTE_FORCE"]}
