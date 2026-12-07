from cyber_detector.detect.graph_detectors import DDoSDetector, PortScanDetector
from cyber_detector.event import Event
from cyber_detector.generator import ATTACKER_IPS, BOTNET_PREFIX, SERVERS, LogGenerator


def tcp(ts: float, src: str, dst: str, port: int) -> Event:
    return Event(ts, src, dst, port, "TCP", "", "OK")


def test_port_scan_triggers_on_fan_out():
    det = PortScanDetector(window_sec=10, min_ports=20)
    alerts = []
    for port in range(1, 31):
        alerts += det.process(tcp(port * 0.1, "6.6.6.6", "10.0.1.10", port))
    assert len(alerts) == 1
    assert alerts[0].attack_type == "PORT_SCAN"
    assert alerts[0].timestamp == 2.0  # 20. farklı portta


def test_same_port_repeatedly_is_not_a_scan():
    det = PortScanDetector(window_sec=10, min_ports=20)
    alerts = []
    for i in range(100):
        alerts += det.process(tcp(i * 0.05, "6.6.6.6", "10.0.1.10", 443))
    assert alerts == []


def test_ddos_ignores_internal_sources():
    det = DDoSDetector(window_sec=5, min_sources=50)
    alerts = []
    for i in range(1, 200):  # 199 farklı iç kaynak
        alerts += det.process(tcp(i * 0.01, f"10.0.0.{i}", "10.0.1.10", 80))
    assert alerts == []


def test_ddos_triggers_on_external_fan_in():
    det = DDoSDetector(window_sec=5, min_sources=50)
    alerts = []
    for i in range(1, 80):
        alerts += det.process(tcp(i * 0.01, f"36.112.0.{i}", "10.0.1.10", 80))
    assert len(alerts) == 1
    assert alerts[0].dst_ip == "10.0.1.10"
    assert len(det.attackers_of("10.0.1.10")) == 79


def test_graph_detectors_on_generated_data():
    events = LogGenerator(seed=42).generate(10_000)
    scan, ddos = PortScanDetector(), DDoSDetector()
    scan_alerts = [a for e in events for a in scan.process(e)]
    ddos_alerts = [a for e in events for a in ddos.process(e)]

    assert {a.src_ip for a in scan_alerts} == {ATTACKER_IPS["PORT_SCAN"]}
    assert len(ddos_alerts) == 1
    assert ddos_alerts[0].dst_ip == SERVERS["web"]


def test_ddos_attackers_are_the_botnet():
    det = DDoSDetector()
    for e in LogGenerator(seed=42).ddos(at=0):
        det.process(e)
    attackers = det.attackers_of(SERVERS["web"])
    assert len(attackers) == 120
    assert all(ip.startswith(BOTNET_PREFIX) for ip in attackers)
