"""Kayan pencere (sliding window) tabanlı hız kuralları.

Fikir: "Son W saniyede bu IP kaç kez X yaptı?" sorusunu her olayda ucuza
cevaplamak.

Her anahtar (IP) için bir Queue tutulur ve içinde olay zamanları vardır.
Yeni olay geldiğinde:

1. zamanı kuyruğun sonuna ekle               -> O(1)
2. pencereden taşan eski zamanları baştan at -> her zaman bir kez eklenip bir
   kez atıldığı için olay başına amortize O(1)
3. kuyruğun uzunluğu = penceredeki olay sayısı

Anahtardan kuyruğa erişim HashTable ile: O(1). Toplam: olay başına O(1).
Bellek: yalnızca pencere içindeki olaylar tutulur, eskiler düşer.
"""

from __future__ import annotations

from cyber_detector import config
from cyber_detector.detect.alert import Alert
from cyber_detector.ds.hash_table import HashTable
from cyber_detector.ds.queue import Queue
from cyber_detector.event import Event


class SlidingWindowCounter:
    """Her anahtar için son ``window_sec`` saniyedeki olay sayısını tutar."""

    def __init__(self, window_sec: float) -> None:
        if window_sec <= 0:
            raise ValueError("window_sec must be positive")
        self.window = window_sec
        self._windows: HashTable[str, Queue[float]] = HashTable()

    def add(self, key: str, timestamp: float) -> int:
        """Olayı ekler, penceredeki güncel sayıyı döndürür."""
        q = self._windows.get(key, None)
        if q is None:
            q = Queue()
            self._windows[key] = q
        q.enqueue(timestamp)
        cutoff = timestamp - self.window
        while q.peek() <= cutoff:  # en az yeni eklenen kalır, boşalmaz
            q.dequeue()
        return len(q)

    def count(self, key: str) -> int:
        q = self._windows.get(key, None)
        return 0 if q is None else len(q)


class _CooldownMixin:
    """Aynı IP için her olayda yeniden alarm üretmeyi engeller.

    Brute-force süren bir saldırganın 40 denemesi 30 ayrı alarm değil,
    tek alarm olmalı. Bir alarmdan sonra ``cooldown`` saniye susulur.
    """

    def _init_cooldown(self, cooldown_sec: float) -> None:
        self._cooldown = cooldown_sec
        self._last_alert: HashTable[str, float] = HashTable()

    def _should_alert(self, key: str, timestamp: float) -> bool:
        last = self._last_alert.get(key, None)
        if last is not None and timestamp - last < self._cooldown:
            return False
        self._last_alert[key] = timestamp
        return True


class BruteForceDetector(_CooldownMixin):
    """Kısa sürede çok sayıda başarısız giriş yapan IP'yi yakalar."""

    name = "brute_force"

    def __init__(
        self,
        window_sec: float = config.BRUTE_FORCE_WINDOW_SEC,
        max_fails: int = config.BRUTE_FORCE_MAX_FAILS,
    ) -> None:
        self.max_fails = max_fails
        self._fails = SlidingWindowCounter(window_sec)
        self._init_cooldown(window_sec)

    def process(self, event: Event) -> list[Alert]:
        if event.status != "FAIL" or event.protocol not in ("SSH", "HTTP"):
            return []
        fails = self._fails.add(event.src_ip, event.timestamp)
        if fails > self.max_fails and self._should_alert(event.src_ip, event.timestamp):
            return [
                Alert(
                    "BRUTE_FORCE",
                    event.src_ip,
                    event.dst_ip,
                    event.timestamp,
                    config.SEVERITY["BRUTE_FORCE"],
                    f"{fails} başarısız giriş / {self._fails.window:g} sn",
                )
            ]
        return []


class FloodDetector(_CooldownMixin):
    """Tek IP'den saniyede aşırı istek (uygulama katmanı seli)."""

    name = "flood"

    def __init__(
        self,
        window_sec: float = config.FLOOD_WINDOW_SEC,
        max_requests: int = config.FLOOD_MAX_REQUESTS,
    ) -> None:
        self.max_requests = max_requests
        self._requests = SlidingWindowCounter(window_sec)
        self._init_cooldown(window_sec * 10)

    def process(self, event: Event) -> list[Alert]:
        count = self._requests.add(event.src_ip, event.timestamp)
        if count > self.max_requests and self._should_alert(event.src_ip, event.timestamp):
            return [
                Alert(
                    "FLOOD",
                    event.src_ip,
                    event.dst_ip,
                    event.timestamp,
                    config.SEVERITY["FLOOD"],
                    f"{count} istek / {self._requests.window:g} sn",
                )
            ]
        return []
