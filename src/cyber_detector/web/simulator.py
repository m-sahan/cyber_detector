"""Attack scenarios for the dashboard's simulator.

An admin presses a button, we build a burst of synthetic attack events and slide them
into the replay stream a moment ahead of the log clock. The real detectors then catch
them exactly as they catch the scripted attacks, so nothing here fakes an alert.

Every run uses a fresh attacker address. The detectors silence a repeat offender for a
while (a cooldown, to avoid alert fatigue), so a fixed address would make the second
click look broken.
"""

from __future__ import annotations

import random
from dataclasses import replace

from cyber_detector import config
from cyber_detector.event import Event
from cyber_detector.generator import SERVERS, LogGenerator

# Documentation/benchmark ranges (RFC 2544): never real hosts, never on our blacklist.
_ATTACKER_NET = "198.18."
BLACKLIST_NET = "185.220.101."  # first entry of config.BLACKLISTED_SUBNETS

SCENARIOS = ("BLACKLIST", "MALICIOUS_PAYLOAD", "DDOS", "BRUTE_FORCE", "PORT_SCAN", "FLOOD")


def _attacker(rng: random.Random) -> str:
    return f"{_ATTACKER_NET}{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def build_attack(kind: str, start: float, seed: int | None = None) -> list[Event]:
    """Events for one attack beginning at log time ``start``, sorted by time.

    Raises ``ValueError`` for an unknown kind."""
    if kind not in SCENARIOS:
        raise ValueError(f"unknown attack: {kind}")
    rng = random.Random(seed)
    gen = LogGenerator(seed=rng.randint(0, 2**31), start_time=start)
    attacker = _attacker(rng)
    web = SERVERS["web"]

    if kind == "BRUTE_FORCE":
        events = gen.brute_force(0, attempts=40, span=20.0)
    elif kind == "PORT_SCAN":
        events = gen.port_scan(0, ports=100, span=5.0)
    elif kind == "DDOS":
        events = gen.ddos(0, bots=120, per_bot=5, span=3.0)
        attacker = ""  # many sources: keep the generator's botnet addresses
    elif kind == "MALICIOUS_PAYLOAD":
        events = gen.malicious_payload(0, requests=8, span=10.0)
    elif kind == "FLOOD":
        count = config.FLOOD_MAX_REQUESTS + 50
        events = [
            Event(gen._time_in(0, config.FLOOD_WINDOW_SEC), attacker, web, 80, "HTTP", "/", "OK")
            for _ in range(count)
        ]
        attacker = ""  # already set
    else:  # BLACKLIST
        source = f"{BLACKLIST_NET}{rng.randint(1, 254)}"
        events = [
            Event(gen._time_in(0, 6.0), source, web, 443, "HTTP", "/", "OK") for _ in range(3)
        ]
        attacker = ""

    if attacker:  # swap the generator's fixed attacker for this run's own address
        original = events[0].src_ip
        events = [replace(e, src_ip=attacker) if e.src_ip == original else e for e in events]
    return sorted(events, key=lambda e: e.timestamp)
