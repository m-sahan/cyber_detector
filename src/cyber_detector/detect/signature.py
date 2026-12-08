"""Trie tabanlı dedektörler: zararlı içerik imzaları ve kara liste."""

from __future__ import annotations

from collections.abc import Iterable

from cyber_detector import config
from cyber_detector.detect.alert import Alert, Cooldown
from cyber_detector.ds.hash_table import HashTable
from cyber_detector.ds.ip_trie import IPTrie
from cyber_detector.ds.trie import AhoCorasick
from cyber_detector.event import Event


class SignatureDetector:
    """İstek içeriğinde bilinen saldırı imzalarını Aho-Corasick ile arar.

    Karşılaştırma büyük/küçük harf duyarsız: saldırganlar ``UnIoN SeLeCt``
    yazarak basit filtreleri atlatmaya çalışır.
    """

    name = "signature"

    def __init__(
        self,
        signatures: Iterable[str] = config.MALICIOUS_SIGNATURES,
        cooldown_sec: float = 60.0,
    ) -> None:
        self._matcher = AhoCorasick(s.lower() for s in signatures)
        self._matcher.build()
        self._cooldown = Cooldown(cooldown_sec)

    def matches(self, payload: str) -> list[str]:
        """Payload içindeki imzalar (tekrarsız, bulunma sırasıyla)."""
        found: list[str] = []
        for _, sig in self._matcher.search(payload.lower()):
            if sig not in found:
                found.append(sig)
        return found

    def process(self, event: Event) -> list[Alert]:
        if not event.payload:
            return []
        found = self.matches(event.payload)
        if found and self._cooldown.allow(event.src_ip, event.timestamp):
            return [
                Alert(
                    "MALICIOUS_PAYLOAD",
                    event.src_ip,
                    event.dst_ip,
                    event.timestamp,
                    config.SEVERITY["MALICIOUS_PAYLOAD"],
                    f"signature: {', '.join(found)}",
                )
            ]
        return []


class BlacklistDetector:
    """Tek IP'leri HashTable'da (O(1)), alt ağları IPTrie'de (O(32)) kontrol eder.

    Neden iki ayrı yapı? Tek IP için tam eşleşme yeter ve HashTable en hızlısı.
    Ama ``185.220.101.0/24`` gibi bir blok 256 adres demektir; ``/8`` ise 16
    milyon. Bunları tek tek tabloya koymak yerine bloğu Trie'de tek düğümle
    temsil ederiz.
    """

    name = "blacklist"

    def __init__(
        self,
        ips: Iterable[str] = config.BLACKLISTED_IPS,
        subnets: Iterable[str] = config.BLACKLISTED_SUBNETS,
        cooldown_sec: float = 300.0,
    ) -> None:
        self._ips: HashTable[str, bool] = HashTable()
        for ip in ips:
            self._ips[ip] = True
        self._subnets = IPTrie()
        for cidr in subnets:
            self._subnets.insert(cidr)
        self._cooldown = Cooldown(cooldown_sec)

    def reason(self, ip: str) -> str | None:
        if ip in self._ips:
            return "blacklisted IP"
        block = self._subnets.longest_match(ip)
        return f"blacklisted network {block}" if block else None

    def process(self, event: Event) -> list[Alert]:
        why = self.reason(event.src_ip)
        if why and self._cooldown.allow(event.src_ip, event.timestamp):
            return [
                Alert(
                    "BLACKLIST",
                    event.src_ip,
                    event.dst_ip,
                    event.timestamp,
                    config.SEVERITY["BLACKLIST"],
                    why,
                )
            ]
        return []
