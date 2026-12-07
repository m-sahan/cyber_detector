"""Alarm modeli ve tüm dedektörlerin uyduğu ortak arayüz."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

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
