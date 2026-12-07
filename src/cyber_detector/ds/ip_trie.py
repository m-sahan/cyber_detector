"""Binary trie for IPv4 CIDR prefixes (longest-prefix match), written from scratch.

Bir IPv4 adresi 32 bittir. Her düğümün iki çocuğu vardır: 0 ve 1. Bir CIDR
bloğu ``192.168.0.0/16`` = "ilk 16 biti şu olan tüm adresler", yani kökten
16 adım inilen düğüm. O düğüme "blok burada bitiyor" işareti konur.

Sorgu: IP'nin bitlerini soldan sağa izleyerek in; yol boyunca rastlanan en
derin işaretli düğüm = en uzun önek eşleşmesi (longest-prefix match).
Yönlendiricilerin (router) paket iletim tablosu da aynı yapıyı kullanır.

* insert : O(prefix uzunluğu) ≤ O(32)
* lookup : O(32) = O(1)  — kara listede kaç blok olduğundan bağımsız
"""

from __future__ import annotations

from cyber_detector.event import int_to_ip, ip_to_int


class _BitNode:
    __slots__ = ("children", "prefix")

    def __init__(self) -> None:
        self.children: list[_BitNode | None] = [None, None]  # [0-biti, 1-biti]
        self.prefix: str | None = None  # bu düğümde biten CIDR (ör. "10.0.0.0/8")


def parse_cidr(cidr: str) -> tuple[int, int]:
    """'10.1.2.3/8' -> (ağ adresi int, önek uzunluğu). Ağ dışı bitleri sıfırlar."""
    if "/" in cidr:
        ip_part, length_part = cidr.split("/", 1)
        if not length_part.isdigit():
            raise ValueError(f"Geçersiz CIDR: {cidr!r}")
        length = int(length_part)
    else:
        ip_part, length = cidr, 32
    if not 0 <= length <= 32:
        raise ValueError(f"Geçersiz önek uzunluğu: {cidr!r}")
    mask = (0xFFFFFFFF << (32 - length)) & 0xFFFFFFFF
    return ip_to_int(ip_part) & mask, length


class IPTrie:
    def __init__(self) -> None:
        self.root = _BitNode()
        self._size = 0

    def insert(self, cidr: str) -> None:
        network, length = parse_cidr(cidr)
        node = self.root
        for i in range(length):
            bit = (network >> (31 - i)) & 1  # soldan i. bit
            child = node.children[bit]
            if child is None:
                child = _BitNode()
                node.children[bit] = child
            node = child
        if node.prefix is None:
            self._size += 1
        node.prefix = f"{int_to_ip(network)}/{length}"

    def longest_match(self, ip: int | str) -> str | None:
        """IP'yi kapsayan en spesifik CIDR bloğu; yoksa None."""
        value = ip_to_int(ip) if isinstance(ip, str) else ip
        node = self.root
        best = node.prefix  # /0 eklendiyse her şeyle eşleşir
        for i in range(32):
            node = node.children[(value >> (31 - i)) & 1]
            if node is None:
                break
            if node.prefix is not None:
                best = node.prefix
        return best

    def __contains__(self, ip: object) -> bool:
        return isinstance(ip, (int, str)) and self.longest_match(ip) is not None

    def __len__(self) -> int:
        return self._size
