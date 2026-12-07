"""IP başına istatistik tablosu.

Alarm üretmez; arayüzde "en aktif IP'ler", bir IP'nin geçmişi ve alarm
skorlaması için gereken sayaçları tutar. Her olayda O(1) güncellenir.
"""

from __future__ import annotations

from dataclasses import dataclass

from cyber_detector.ds.hash_table import HashTable
from cyber_detector.event import Event


@dataclass(slots=True)
class IPStats:
    first_seen: float
    last_seen: float
    requests: int = 0
    fails: int = 0
    bytes_hint: int = 0  # payload uzunluklarının toplamı (kaba trafik hacmi)

    @property
    def fail_ratio(self) -> float:
        return self.fails / self.requests if self.requests else 0.0


class IPTracker:
    name = "ip_tracker"

    def __init__(self) -> None:
        # Anahtar olarak IP'nin 32 bit tam sayı hali: string hash'lemekten ucuz.
        self._stats: HashTable[int, IPStats] = HashTable()

    def update(self, event: Event) -> IPStats:
        key = event.src_ip_int
        stats = self._stats.get(key, None)
        if stats is None:
            stats = IPStats(first_seen=event.timestamp, last_seen=event.timestamp)
            self._stats[key] = stats
        stats.requests += 1
        stats.fails += event.status == "FAIL"
        stats.last_seen = event.timestamp
        stats.bytes_hint += len(event.payload)
        return stats

    def get(self, ip_int: int) -> IPStats | None:
        return self._stats.get(ip_int, None)

    def __len__(self) -> int:
        return len(self._stats)

    def items(self):
        return self._stats.items()
