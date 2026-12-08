"""The tools page: the project's own structures, one question at a time.

``Toolbox`` holds a private copy of the blacklist and the signature matcher. They are
built once and only read afterwards, so request threads can share them without a lock
and the detection engine's own copies are never touched.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from cyber_detector import config
from cyber_detector.ds.hash_table import HashTable
from cyber_detector.ds.ip_trie import IPTrie
from cyber_detector.ds.trie import AhoCorasick
from cyber_detector.event import ip_to_int

MAX_PAYLOAD_CHARS = 2_000


@dataclass(frozen=True, slots=True)
class Toolbox:
    ips: HashTable
    subnets: IPTrie
    matcher: AhoCorasick

    @classmethod
    def build(cls) -> Toolbox:
        ips: HashTable[str, bool] = HashTable()
        for ip in config.BLACKLISTED_IPS:
            ips[ip] = True
        subnets = IPTrie()
        for cidr in config.BLACKLISTED_SUBNETS:
            subnets.insert(cidr)
        matcher = AhoCorasick(s.lower() for s in config.MALICIOUS_SIGNATURES)
        matcher.build()
        return cls(ips, subnets, matcher)

    # ------------------------------------------------------------------ IP lookup
    def lookup_ip(self, raw: str) -> dict[str, Any]:
        """Is this address blacklisted, and which structure said so?

        Raises ``ValueError`` if ``raw`` is not a dotted IPv4 address."""
        ip = raw.strip()
        ip_to_int(ip)  # validates; raises ValueError
        if ip in self.ips:
            return {
                "ip": ip,
                "listed": True,
                "reason": "Exact match on the blacklist",
                "structure": "Hash table",
                "cost": "O(1) on average",
                "block": None,
            }
        block = self.subnets.longest_match(ip)
        if block:
            return {
                "ip": ip,
                "listed": True,
                "reason": f"Inside the blacklisted network {block}",
                "structure": "IP trie (longest prefix match)",
                "cost": "O(32) bit steps, whatever the list size",
                "block": block,
            }
        return {
            "ip": ip,
            "listed": False,
            "reason": "Not on the blacklist",
            "structure": "Hash table, then IP trie",
            "cost": "O(1) + O(32)",
            "block": None,
        }

    def blacklist(self) -> dict[str, list[str]]:
        return {"ips": list(config.BLACKLISTED_IPS), "subnets": list(config.BLACKLISTED_SUBNETS)}

    # ------------------------------------------------------------------ payload scan
    def scan_payload(self, text: str) -> dict[str, Any]:
        """Finds attack signatures in one pass with Aho-Corasick, ignoring letter case.

        Raises ``ValueError`` if the text is too long."""
        if len(text) > MAX_PAYLOAD_CHARS:
            raise ValueError(f"payload is longer than {MAX_PAYLOAD_CHARS} characters")
        found = [
            {"signature": sig, "start": start, "end": start + len(sig)}
            for start, sig in self.matcher.search(text.lower())
        ]
        found.sort(key=lambda m: (m["start"], m["end"]))
        return {
            "length": len(text),
            "clean": not found,
            "matches": found,
            "signatures": len(config.MALICIOUS_SIGNATURES),
            "structure": "Aho-Corasick automaton",
            "cost": "O(n + matches), one pass",
        }
