"""Detection engine: tüm parçaları tek boru hattında birleştirir.

    olay akışı ──► IPTracker (istatistik)
                └► her dedektör.process(olay) ──► alarmlar ──► Heap (önceliğe göre)

Motor dedektörlerin iç yapısını bilmez; yalnızca ``Detector`` arayüzüne
(``name`` + ``process``) güvenir. Yeni bir dedektör eklemek için motora
dokunmak gerekmez (açık/kapalı ilkesi: genişlemeye açık, değişikliğe kapalı).
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from cyber_detector.detect.alert import Alert, Detector
from cyber_detector.detect.graph_detectors import DDoSDetector, PortScanDetector
from cyber_detector.detect.ip_tracker import IPStats, IPTracker
from cyber_detector.detect.signature import BlacklistDetector, SignatureDetector
from cyber_detector.detect.sliding_window import BruteForceDetector, FloodDetector
from cyber_detector.ds.hash_table import HashTable
from cyber_detector.ds.heap import Heap, top_k
from cyber_detector.event import Event, int_to_ip


def default_detectors() -> list[Detector]:
    return [
        BlacklistDetector(),
        SignatureDetector(),
        BruteForceDetector(),
        FloodDetector(),
        PortScanDetector(),
        DDoSDetector(),
    ]


def _alert_priority(alert: Alert) -> tuple[int, float]:
    # Önce şiddet (büyük olan önce), eşitlikte daha erken olan önce.
    return alert.severity, -alert.timestamp


@dataclass
class EngineStats:
    events: int = 0
    alerts: int = 0
    elapsed_sec: float = 0.0
    # Dedektör başına harcanan süre (profiling açıksa)
    detector_time: dict[str, float] = field(default_factory=dict)

    @property
    def throughput(self) -> float:
        return self.events / self.elapsed_sec if self.elapsed_sec else 0.0


class DetectionEngine:
    def __init__(
        self,
        detectors: Iterable[Detector] | None = None,
        profile: bool = False,
    ) -> None:
        self.detectors = list(detectors) if detectors is not None else default_detectors()
        self.tracker = IPTracker()
        self.alerts: Heap[Alert] = Heap(key=_alert_priority, max_heap=True)
        self.history: list[Alert] = []  # oluşma sırasıyla tüm alarmlar
        self.profile = profile
        self._det_time: HashTable[str, float] = HashTable()
        self.stats = EngineStats()

    def process(self, event: Event) -> list[Alert]:
        """Tek olayı tüm dedektörlerden geçirir, üretilen alarmları döndürür."""
        self.tracker.update(event)
        raised: list[Alert] = []
        for det in self.detectors:
            if self.profile:
                t0 = time.perf_counter()
                raised += det.process(event)
                self._det_time[det.name] = (
                    self._det_time.get(det.name, 0.0) + time.perf_counter() - t0
                )
            else:
                raised += det.process(event)
        for alert in raised:
            self.record_alert(alert)
        self.stats.events += 1
        return raised

    def record_alert(self, alert: Alert) -> None:
        """Files an alert in the priority heap, the history and the counters.

        ``process`` uses this for alerts its own detectors raise. Callers outside the
        engine, such as the web login guard, use it for alerts raised elsewhere.
        """
        self.alerts.push(alert)
        self.history.append(alert)
        self.stats.alerts += 1

    def run(
        self,
        events: Iterable[Event],
        on_alert: Callable[[Alert], None] | None = None,
    ) -> EngineStats:
        """Bir olay akışının tamamını işler. ``on_alert`` her alarmda çağrılır."""
        start = time.perf_counter()
        for event in events:
            for alert in self.process(event):
                if on_alert is not None:
                    on_alert(alert)
        self.stats.elapsed_sec += time.perf_counter() - start
        self.stats.detector_time = dict(self._det_time.items())
        return self.stats

    def ranked_alerts(self) -> list[Alert]:
        """Tüm alarmlar, en öncelikliden başlayarak (heap'i bozmadan)."""
        copy: Heap[Alert] = Heap(self.history, key=_alert_priority, max_heap=True)
        return [copy.pop() for _ in range(len(copy))]

    def top_talkers(self, k: int = 10) -> list[tuple[str, IPStats]]:
        """En çok istek yapan k IP. Heap tabanlı top-k: O(n log k)."""
        best = top_k(self.tracker.items(), k, key=lambda kv: kv[1].requests)
        return [(int_to_ip(ip), stats) for ip, stats in best]
