"""Graf tabanlı dedektörler: port tarama (fan-out) ve DDoS (fan-in).

İkisi de aynı soruyu sorar, yalnızca yön farklıdır:

    Port tarama: bir kaynaktan ÇIKAN farklı (hedef:port) sayısı   -> out-degree
    DDoS       : bir hedefe GELEN farklı kaynak sayısı             -> in-degree

      port tarama                       DDoS
      ┌──► web:21                       bot1 ──┐
    A ┼──► web:22                       bot2 ──┼──► web
      ┼──► web:23                       bot3 ──┤
      └──► ...                          ...  ──┘
"""

from __future__ import annotations

from collections.abc import Iterable

from cyber_detector import config
from cyber_detector.detect.alert import Alert, Cooldown
from cyber_detector.ds.graph import TemporalGraph
from cyber_detector.ds.ip_trie import IPTrie
from cyber_detector.event import Event


def _build_internal(networks: Iterable[str]) -> IPTrie:
    trie = IPTrie()
    for cidr in networks:
        trie.insert(cidr)
    return trie


class PortScanDetector:
    name = "port_scan"

    def __init__(
        self,
        window_sec: float = config.PORT_SCAN_WINDOW_SEC,
        min_ports: int = config.PORT_SCAN_MIN_PORTS,
    ) -> None:
        self.min_ports = min_ports
        self.graph = TemporalGraph(window_sec)
        self._cooldown = Cooldown(window_sec * 6)

    def process(self, event: Event) -> list[Alert]:
        # Düğümler metin değil tam sayı: hedef = (IP << 16) | port, 48 bitlik tek sayı.
        # Profiling, metin anahtarların hash'lenmesinin sürenin yarısını yediğini gösterdi;
        # tam sayı hash'i tek çarpma işlemidir. (Ayrıntı: docs/optimization.md)
        src = event.src_ip_int
        target = (event.dst_ip_int << 16) | event.dst_port
        self.graph.add_connection(src, target, event.timestamp)
        fan_out = self.graph.out_degree(src)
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


class DDoSDetector:
    """Bir hedefe kısa sürede çok sayıda FARKLI DIŞ kaynaktan bağlantı.

    İç ağ (ör. 10.0.0.0/8) sayılmaz: yoğun saatte yüzlerce çalışanın web
    sunucusuna bağlanması saldırı değildir. İç ağ kontrolü IPTrie ile O(32).
    """

    name = "ddos"

    def __init__(
        self,
        window_sec: float = config.DDOS_WINDOW_SEC,
        min_sources: int = config.DDOS_MIN_SOURCES,
        internal_networks: Iterable[str] = config.INTERNAL_NETWORKS,
    ) -> None:
        self.min_sources = min_sources
        self.graph = TemporalGraph(window_sec)
        self._internal = _build_internal(internal_networks)
        self._cooldown = Cooldown(window_sec * 6)

    def process(self, event: Event) -> list[Alert]:
        if event.src_ip in self._internal:
            return []
        self.graph.add_connection(event.src_ip, event.dst_ip, event.timestamp)
        fan_in = self.graph.in_degree(event.dst_ip)
        if fan_in >= self.min_sources and self._cooldown.allow(event.dst_ip, event.timestamp):
            return [
                Alert(
                    "DDOS",
                    "*",
                    event.dst_ip,
                    event.timestamp,
                    config.SEVERITY["DDOS"],
                    f"{fan_in} distinct external sources / {self.graph.window:g} s",
                )
            ]
        return []

    def attackers_of(self, dst_ip: str) -> list[str]:
        """Şu an pencerede hedefe bağlanan dış kaynaklar (botnet üyeleri)."""
        return list(self.graph.predecessors(dst_ip))
