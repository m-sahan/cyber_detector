import pytest

from cyber_detector.event import Event, int_to_ip, ip_to_int


def test_ip_round_trip():
    for ip in ["0.0.0.0", "10.0.0.1", "192.168.1.10", "255.255.255.255"]:
        assert int_to_ip(ip_to_int(ip)) == ip


def test_ip_to_int_value():
    assert ip_to_int("192.168.1.10") == 3232235786


@pytest.mark.parametrize("bad", ["1.2.3", "1.2.3.4.5", "256.1.1.1", "a.b.c.d", ""])
def test_invalid_ip(bad):
    with pytest.raises(ValueError):
        ip_to_int(bad)


def test_event_csv_round_trip():
    e = Event(1733230000.5, "10.0.0.5", "10.0.0.1", 22, "SSH", "", "FAIL")
    assert Event.from_row(e.to_row()) == e


def test_event_rejects_bad_port():
    with pytest.raises(ValueError):
        Event(0.0, "10.0.0.5", "10.0.0.1", 70000, "TCP", "", "OK")


def test_event_rejects_bad_status():
    with pytest.raises(ValueError):
        Event(0.0, "10.0.0.5", "10.0.0.1", 80, "HTTP", "/", "MAYBE")


def test_event_caches_integer_ips_but_ignores_them_in_equality():
    e = Event(1.0, "10.0.0.5", "10.0.0.1", 22, "SSH", "", "OK")
    assert e.src_ip_int == ip_to_int("10.0.0.5")
    assert e.dst_ip_int == ip_to_int("10.0.0.1")
    assert "src_ip_int" not in repr(e)
