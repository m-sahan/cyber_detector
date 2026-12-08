from pathlib import Path

from cyber_detector import config
from cyber_detector.generator import (
    ATTACKER_IPS,
    LogGenerator,
    read_events,
    write_events,
)


def test_same_seed_gives_same_output():
    a = LogGenerator(seed=7).generate(500)
    b = LogGenerator(seed=7).generate(500)
    assert a == b


def test_different_seed_gives_different_output():
    a = LogGenerator(seed=1).generate(500)
    b = LogGenerator(seed=2).generate(500)
    assert a != b


def test_events_are_sorted_by_time():
    events = LogGenerator(seed=3).generate(1000)
    times = [e.timestamp for e in events]
    assert times == sorted(times)


def test_every_attack_type_is_injected():
    gen = LogGenerator(seed=4)
    gen.generate(200)
    injected = {r.attack_type for r in gen.truth}
    assert injected == {"BRUTE_FORCE", "PORT_SCAN", "DDOS", "MALICIOUS_PAYLOAD", "BLACKLIST"}


def test_brute_force_exceeds_threshold():
    events = LogGenerator(seed=5).brute_force(at=0)
    fails = [e for e in events if e.status == "FAIL"]
    assert len(fails) > config.BRUTE_FORCE_MAX_FAILS
    span = max(e.timestamp for e in events) - min(e.timestamp for e in events)
    assert span <= config.BRUTE_FORCE_WINDOW_SEC


def test_attackers_are_not_blacklisted():
    # Aksi halde kara liste dedektörü diğer saldırıları "yanlış sebeple" yakalardı.
    for ip in ATTACKER_IPS.values():
        assert ip not in config.BLACKLISTED_IPS


def test_csv_round_trip(tmp_path: Path):
    events = LogGenerator(seed=6).generate(300)
    path = tmp_path / "events.csv"
    write_events(events, path)
    assert list(read_events(path)) == events


def test_start_time_shifts_the_whole_log_without_changing_its_shape():
    base = LogGenerator(seed=7, start_time=1_000_000.0).generate(300)
    moved = LogGenerator(seed=7, start_time=1_000_500.0).generate(300)
    assert len(base) == len(moved)
    pairs = zip(base, moved, strict=True)
    assert all(abs((m.timestamp - b.timestamp) - 500.0) < 0.002 for b, m in pairs)
