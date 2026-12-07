"""Sistemin taşıdığı tek veri birimi: bir ağ olayı (Event).

Log üreteci olay üretir, ayrıştırıcı log satırını Event'e çevirir,
her dedektör aynı Event nesnesini alır.
"""

from __future__ import annotations

from dataclasses import dataclass, field

CSV_HEADER = ["timestamp", "src_ip", "dst_ip", "dst_port", "protocol", "payload", "status"]
VALID_PROTOCOLS = {"TCP", "UDP", "HTTP", "SSH", "ICMP"}
VALID_STATUSES = {"OK", "FAIL"}


# ---------------------------------------------------------------------------
# IP yardımcıları
# IP'yi 32 bitlik tam sayıya çevirmek iki işe yarar:
#   1) HashTable'da anahtar olarak string yerine int hash'lemek daha ucuzdur.
#   2) CIDR Trie'si IP'nin bitleri üzerinde gezinir.
# Hazır `ipaddress` modülü yerine kendimiz yazıyoruz (projenin şartı).
# ---------------------------------------------------------------------------


def ip_to_int(ip: str) -> int:
    """'192.168.1.10' -> 3232235786.  Geçersiz IP'de ValueError."""
    parts = ip.strip().split(".")
    if len(parts) != 4:
        raise ValueError(f"Geçersiz IP: {ip!r}")
    value = 0
    for part in parts:
        if not part.isdigit():
            raise ValueError(f"Geçersiz IP: {ip!r}")
        octet = int(part)
        if octet > 255:
            raise ValueError(f"Geçersiz IP: {ip!r}")
        value = (value << 8) | octet
    return value


def int_to_ip(value: int) -> str:
    """3232235786 -> '192.168.1.10'."""
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError(f"IP aralık dışı: {value}")
    return ".".join(str((value >> shift) & 0xFF) for shift in (24, 16, 8, 0))


# ---------------------------------------------------------------------------
# Event
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Event:
    timestamp: float  # olayın zamanı (saniye, Unix epoch)
    src_ip: str  # kaynak IP
    dst_ip: str  # hedef IP
    dst_port: int  # hedef port (0-65535)
    protocol: str  # TCP / UDP / HTTP / SSH / ICMP
    payload: str  # istek içeriği (HTTP yolu, sorgu vb.); boş olabilir
    status: str  # OK / FAIL (giriş denemesi sonucu vb.)
    # IP'lerin tam sayı hali: bir kez hesaplanıp saklanır (optimizasyon, bkz. docs/optimization.md).
    # Karşılaştırmaya ve ekrana basmaya katılmaz; yalnızca hızlı anahtar olarak kullanılır.
    src_ip_int: int = field(init=False, repr=False, compare=False)
    dst_ip_int: int = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        # Doğrulama: bozuk satırlar sistemin içine girmesin. ip_to_int geçersiz IP'de
        # ValueError fırlatır; sonucu da atmak yerine saklıyoruz.
        self.src_ip_int = ip_to_int(self.src_ip)
        self.dst_ip_int = ip_to_int(self.dst_ip)
        if not 0 <= self.dst_port <= 65535:
            raise ValueError(f"Geçersiz port: {self.dst_port}")
        if self.protocol not in VALID_PROTOCOLS:
            raise ValueError(f"Geçersiz protokol: {self.protocol}")
        if self.status not in VALID_STATUSES:
            raise ValueError(f"Geçersiz durum: {self.status}")

    def to_row(self) -> list[str]:
        """CSV'ye yazılacak satır (CSV_HEADER sırasıyla)."""
        return [
            f"{self.timestamp:.3f}",
            self.src_ip,
            self.dst_ip,
            str(self.dst_port),
            self.protocol,
            self.payload,
            self.status,
        ]

    @classmethod
    def from_row(cls, row: list[str]) -> Event:
        """CSV satırından Event. Ayrıştırıcı bunu kullanacak."""
        if len(row) != len(CSV_HEADER):
            raise ValueError(f"Beklenen {len(CSV_HEADER)} alan, gelen {len(row)}")
        ts, src, dst, port, proto, payload, status = row
        return cls(float(ts), src, dst, int(port), proto.upper(), payload, status.upper())
