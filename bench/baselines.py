"""Karşılaştırma için alternatif (baseline) yapılar.

Adil karşılaştırma ilkesi: kendi yapılarımız saf Python ile yazıldı. Onları
C ile yazılmış yerleşik yapılarla (``dict``, ``in``, ``sorted``) kıyaslamak
algoritmayı değil dili ölçer. Bu yüzden her alternatifin de saf Python
sürümünü yazıyoruz; yerleşik sürümler yalnızca "referans" olarak gösterilir.
"""

from __future__ import annotations

from cyber_detector import config
from cyber_detector.detect.alert import Alert, Cooldown
from cyber_detector.ds.graph import TemporalGraph
from cyber_detector.event import Event


class LinearTable:
    """Sırasız liste, doğrusal arama. get: O(n)."""

    def __init__(self) -> None:
        self._keys: list[int] = []
        self._values: list[object] = []

    def put(self, key: int, value: object) -> None:
        for i, k in enumerate(self._keys):
            if k == key:
                self._values[i] = value
                return
        self._keys.append(key)
        self._values.append(value)

    def build(self, pairs: list[tuple[int, object]]) -> None:
        """Toplu kurulum (anahtarların benzersiz olduğu biliniyorsa): O(n)."""
        for k, v in pairs:
            self._keys.append(k)
            self._values.append(v)

    def get(self, key: int, default: object = None) -> object:
        keys = self._keys
        for i in range(len(keys)):
            if keys[i] == key:
                return self._values[i]
        return default


class SortedArrayTable:
    """Sıralı dizi + kendi yazdığımız ikili arama. get: O(log n), ekleme: O(n)."""

    def __init__(self) -> None:
        self._keys: list[int] = []
        self._values: list[object] = []

    def _search(self, key: int) -> int:
        lo, hi = 0, len(self._keys)
        while lo < hi:
            mid = (lo + hi) // 2
            if self._keys[mid] < key:
                lo = mid + 1
            else:
                hi = mid
        return lo

    def put(self, key: int, value: object) -> None:
        i = self._search(key)
        if i < len(self._keys) and self._keys[i] == key:
            self._values[i] = value
        else:
            self._keys.insert(i, key)  # sağdaki her şey kayar: O(n)
            self._values.insert(i, value)

    def build(self, pairs: list[tuple[int, object]]) -> None:
        for k, v in sorted(pairs, key=lambda kv: kv[0]):
            self._keys.append(k)
            self._values.append(v)

    def get(self, key: int, default: object = None) -> object:
        i = self._search(key)
        if i < len(self._keys) and self._keys[i] == key:
            return self._values[i]
        return default


def naive_multi_search(patterns: list[str], text: str) -> list[tuple[int, str]]:
    """Her imza için metnin her konumunu karakter karakter dene: O(n · k · m)."""
    found = []
    n = len(text)
    for p in patterns:
        m = len(p)
        for i in range(n - m + 1):
            j = 0
            while j < m and text[i + j] == p[j]:
                j += 1
            if j == m:
                found.append((i, p))
    return found


class AdjacencyMatrix:
    """V x V bit matrisi (bytearray: hücre başına 1 bayt). Bellek: O(V²)."""

    def __init__(self, num_nodes: int) -> None:
        self.n = num_nodes
        self._cells = bytearray(num_nodes * num_nodes)

    def add_edge(self, u: int, v: int) -> None:
        self._cells[u * self.n + v] = 1

    def has_edge(self, u: int, v: int) -> bool:
        return self._cells[u * self.n + v] == 1

    def in_degree(self, v: int) -> int:
        """Sütundaki 1'leri say: O(V)."""
        cells, n = self._cells, self.n
        return sum(cells[u * n + v] for u in range(n))

    def out_degree(self, u: int) -> int:
        """Satırdaki 1'leri say: O(V)."""
        start = u * self.n
        return sum(self._cells[start : start + self.n])


class StringKeyPortScanDetector:
    """Port tarama dedektörünün OPTİMİZASYON ÖNCESİ hali (metin anahtarlı graf).

    Öncesi/sonrası karşılaştırmasını aynı makinede, aynı anda yapabilmek için
    saklanıyor. Mantık birebir aynı; tek fark graf düğümlerinin türü.
    """

    name = "port_scan_str"

    def __init__(
        self,
        window_sec: float = config.PORT_SCAN_WINDOW_SEC,
        min_ports: int = config.PORT_SCAN_MIN_PORTS,
    ) -> None:
        self.min_ports = min_ports
        self.graph = TemporalGraph(window_sec)
        self._cooldown = Cooldown(window_sec * 6)

    def process(self, event: Event) -> list[Alert]:
        target = f"{event.dst_ip}:{event.dst_port}"
        self.graph.add_connection(event.src_ip, target, event.timestamp)
        fan_out = self.graph.out_degree(event.src_ip)
        if fan_out >= self.min_ports and self._cooldown.allow(event.src_ip, event.timestamp):
            return [
                Alert(
                    "PORT_SCAN",
                    event.src_ip,
                    event.dst_ip,
                    event.timestamp,
                    config.SEVERITY["PORT_SCAN"],
                    f"{fan_out} distinct ports / {self.graph.window:g} s",
                )
            ]
        return []
