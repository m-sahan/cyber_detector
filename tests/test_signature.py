from cyber_detector import config
from cyber_detector.detect.signature import BlacklistDetector, SignatureDetector
from cyber_detector.event import Event
from cyber_detector.generator import ATTACKER_IPS, LogGenerator


def http(payload: str, src: str = "9.9.9.9", ts: float = 0.0) -> Event:
    return Event(ts, src, "10.0.1.10", 80, "HTTP", payload, "OK")


def test_signature_is_case_insensitive():
    det = SignatureDetector()
    assert det.matches("/products?id=5 UnIoN SeLeCt password") == ["union select"]


def test_clean_payload_has_no_match():
    det = SignatureDetector()
    assert det.matches("/search?q=laptop") == []
    assert det.process(http("/index.html")) == []


def test_signature_alert_and_cooldown():
    det = SignatureDetector(cooldown_sec=60)
    first = det.process(http("/login?user=admin' OR 1=1 --", ts=0))
    again = det.process(http("/x?q=<script>", ts=10))
    later = det.process(http("/x?q=<script>", ts=100))
    assert len(first) == 1 and first[0].attack_type == "MALICIOUS_PAYLOAD"
    assert again == []
    assert len(later) == 1


def test_blacklist_exact_ip_and_subnet():
    det = BlacklistDetector(ips=["1.1.1.1"], subnets=["45.155.205.0/24"])
    assert det.reason("1.1.1.1") == "kara listedeki IP"
    assert det.reason("45.155.205.77") == "kara listedeki ağ 45.155.205.0/24"
    assert det.reason("45.155.206.1") is None


def test_detectors_on_generated_data():
    events = LogGenerator(seed=42).generate(10_000)
    sig, bl = SignatureDetector(), BlacklistDetector()
    sig_ips = {a.src_ip for e in events for a in sig.process(e)}
    bl_ips = {a.src_ip for e in events for a in bl.process(e)}

    assert sig_ips == {ATTACKER_IPS["MALICIOUS_PAYLOAD"]}
    assert config.BLACKLISTED_IPS[0] in bl_ips
    assert len(bl_ips) == 2  # tek IP + alt ağdan bir IP
    assert all(ip.startswith(("203.0.113.", "185.220.101.")) for ip in bl_ips)
