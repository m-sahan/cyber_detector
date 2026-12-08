import time

import pytest

from cyber_detector.generator import LogGenerator
from cyber_detector.web.services import DetectionService, alert_to_dict


@pytest.fixture(scope="module")
def stream():
    """A small but fixed event stream that contains attacks."""
    return LogGenerator(seed=42).generate(2_000)


def run_to_end(service: DetectionService) -> None:
    for _ in range(10_000):  # upper bound against an endless loop
        service.tick()
        if service.snapshot()["finished"]:
            return
    raise AssertionError("stream did not finish")


def test_rejects_non_positive_speed_and_refresh(stream):
    with pytest.raises(ValueError):
        DetectionService(stream, speed=0)
    with pytest.raises(ValueError):
        DetectionService(stream, refresh_sec=-1)


def test_tick_processes_only_events_whose_time_has_come(stream):
    service = DetectionService(stream, speed=1.0, refresh_sec=1.0)  # one tick = 1 s
    n = service.tick()
    expected = sum(1 for e in stream if e.timestamp <= stream[0].timestamp + 1.0)
    assert n == expected
    snap = service.snapshot()
    assert snap["processed"] == expected
    assert not snap["finished"]


def test_full_replay_finishes_and_detects_attacks(stream):
    service = DetectionService(stream, speed=100.0, refresh_sec=1.0)
    run_to_end(service)
    snap = service.snapshot()
    assert snap["finished"]
    assert snap["processed"] == snap["total"] == len(stream)
    assert snap["alert_count"] > 0
    assert sum(snap["alerts_by_type"].values()) == snap["alert_count"]


def test_snapshot_top_talkers_is_sorted_and_flags_alerted_ips(stream):
    service = DetectionService(stream, speed=100.0, refresh_sec=1.0)
    run_to_end(service)
    talkers = service.snapshot(top=5)["top_talkers"]
    assert len(talkers) == 5
    counts = [t["requests"] for t in talkers]
    assert counts == sorted(counts, reverse=True)
    assert set(talkers[0]) == {"ip", "requests", "fails", "alerted"}


def test_alerts_since_returns_only_new_alerts_in_order(stream):
    service = DetectionService(stream, speed=100.0, refresh_sec=1.0)
    run_to_end(service)
    everything = service.alerts_since()
    assert [a["id"] for a in everything] == list(range(len(everything)))
    assert service.alerts_since(everything[-1]["id"]) == []
    assert service.alerts_since(1) == everything[2:]


def test_alerts_since_before_any_alert_is_empty():
    service = DetectionService([], speed=1.0)
    assert service.alerts_since() == []


def test_empty_stream_is_finished_immediately():
    service = DetectionService([])
    snap = service.snapshot()
    assert snap["finished"] and snap["total"] == 0
    service.tick()  # must not raise


def test_alert_to_dict_has_json_friendly_fields(stream):
    service = DetectionService(stream, speed=100.0, refresh_sec=1.0)
    run_to_end(service)
    first = service.alerts_since()[0]
    assert set(first) == {
        "id",
        "type",
        "src_ip",
        "dst_ip",
        "timestamp",
        "severity",
        "detail",
        "live",
        "wall_time",
    }
    alert = service._engine.history[0]
    assert alert_to_dict(0, alert) == first


def test_background_thread_runs_to_completion_and_stops(stream):
    service = DetectionService(stream, speed=10_000.0, refresh_sec=0.01)
    service.start()
    service.start()  # a second call must not start a second thread
    deadline = time.monotonic() + 5
    while not service.snapshot()["finished"] and time.monotonic() < deadline:
        time.sleep(0.01)
    assert service.snapshot()["finished"]
    service.stop()
    assert not service.running
    service.stop()  # safe to call again


def test_snapshot_is_safe_while_thread_is_running(stream):
    service = DetectionService(stream, speed=500.0, refresh_sec=0.005)
    service.start()
    try:
        for _ in range(200):
            snap = service.snapshot()
            assert snap["processed"] <= snap["total"]
            service.alerts_since(-1)
    finally:
        service.stop()


def test_live_alert_is_restamped_and_marked_live(stream):
    from cyber_detector.detect.alert import Alert

    service = DetectionService(stream, speed=1000.0)
    for _ in range(5):
        service.tick()
    alert = Alert(
        timestamp=0.0,
        attack_type="BRUTE_FORCE",
        src_ip="10.0.0.9",
        dst_ip="127.0.0.1",
        severity=3,
        detail="login",
    )
    service.record_live_alert(alert, wall_time=1_234.5)
    last = service.alerts_since(-1)[-1]
    assert last["live"] is True
    assert last["wall_time"] == 1_234.5
    assert last["timestamp"] > 0.0  # restamped with replay time, not 0
    assert service.snapshot()["alert_count"] >= 1
