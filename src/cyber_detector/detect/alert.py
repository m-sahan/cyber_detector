"""Alarm modeli ve tüm dedektörlerin uyduğu ortak arayüz."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from cyber_detector.ds.hash_table import HashTable
from cyber_detector.event import Event


@dataclass(frozen=True, slots=True)
class Alert:
    attack_type: str  # config.SEVERITY anahtarlarından biri
    src_ip: str  # şüpheli kaynak ("*": birden çok kaynak, ör. DDoS)
    dst_ip: str
    timestamp: float  # alarmı tetikleyen olayın zamanı
    severity: int  # 1-10, alarm motoru bu değere göre sıralayacak
    detail: str  # insan için açıklama


class Detector(Protocol):
    """Her dedektör olayları tek tek alır, gerekirse alarm döndürür.

    ``Protocol`` kullanmak, dedektörlerin ortak bir üst sınıftan türemesini
    zorunlu kılmaz: ``process`` metodu olan her sınıf bir Detector'dür
    (duck typing'in tip denetimli hali).
    """

    name: str

    def process(self, event: Event) -> list[Alert]: ...


class Cooldown:
    """Aynı anahtar için ``seconds`` içinde tekrar alarm vermeyi engeller.

    Saldırgan 40 deneme yaptığında 40 alarm değil tek alarm görmek isteriz;
    aksi halde gerçek tehditler gürültüde kaybolur ("alarm yorgunluğu").
    """

    def __init__(self, seconds: float) -> None:
        self.seconds = seconds
        self._last: HashTable[str, float] = HashTable()

    def allow(self, key: str, timestamp: float) -> bool:
        last = self._last.get(key, None)
        if last is not None and timestamp - last < self.seconds:
            return False
        self._last[key] = timestamp
        return True
