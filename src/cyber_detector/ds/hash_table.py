"""Hash table with separate chaining, written from scratch.

Python'un yerleşik ``dict`` yapısı kullanılmadan yazılmıştır.

Tasarım
-------
* **Kovalar (buckets):** sabit uzunlukta bir Python listesi. Her kova, aynı
  indekse düşen anahtarların tek yönlü bağlı listesinin başını tutar.
* **Çakışma çözümü:** ayrık zincirleme (separate chaining).
* **Kapasite:** her zaman 2'nin kuvveti. Böylece ``h % capacity`` yerine çok
  daha ucuz olan ``h & (capacity - 1)`` kullanılabilir.
* **Yeniden boyutlandırma:** yük faktörü (eleman / kova) 0.75'i geçince
  kapasite iki katına çıkar ve tüm elemanlar yeniden dağıtılır.

Karmaşıklık
-----------
================  ==============  ============
İşlem             Ortalama        En kötü
================  ==============  ============
put / get / remove  O(1)          O(n)
resize            O(n)            O(n)
put (amortize)    O(1)            —
================  ==============  ============

En kötü durum, tüm anahtarlar aynı kovaya düştüğünde oluşur; iyi bir hash
fonksiyonu ve 0.75 yük faktörü sınırı bunu pratikte önler.
"""

from __future__ import annotations

from collections.abc import Hashable, Iterator
from typing import Generic, TypeVar

K = TypeVar("K", bound=Hashable)
V = TypeVar("V")

_DEFAULT_CAPACITY = 16
_MAX_LOAD_FACTOR = 0.75
_MISSING = object()  # get() için "varsayılan verilmedi" işareti

# FNV-1a sabitleri (32 bit)
_FNV_OFFSET = 0x811C9DC5
_FNV_PRIME = 0x01000193
# Knuth'un çarpımsal hash sabiti: 2^32 / altın oran
_KNUTH = 2654435761
_MASK32 = 0xFFFFFFFF


def hash_key(key: Hashable) -> int:
    """Anahtarı 32 bitlik bir tam sayıya dönüştürür.

    * ``int``  -> Knuth çarpımsal hash. IP adresleri (ardışık sayılar) gibi
      birbirine yakın değerleri kovalara yayar.
    * ``str``  -> FNV-1a. Her baytı karıştırarak benzer metinlerin farklı
      hash almasını sağlar.
    * diğer    -> Python'un ``hash()`` fonksiyonuna düşer (ör. tuple anahtarlar).
    """
    if isinstance(key, bool):  # bool, int'in alt sınıfı; ayrı tutalım
        key = int(key)
    if isinstance(key, int):
        return ((key & _MASK32) * _KNUTH) & _MASK32
    if isinstance(key, str):
        h = _FNV_OFFSET
        for byte in key.encode("utf-8"):
            h ^= byte
            h = (h * _FNV_PRIME) & _MASK32
        return h
    return hash(key) & _MASK32


class _Node(Generic[K, V]):
    """Zincirdeki tek bir eleman."""

    __slots__ = ("key", "value", "next")

    def __init__(self, key: K, value: V, next_node: _Node[K, V] | None) -> None:
        self.key = key
        self.value = value
        self.next = next_node


class HashTable(Generic[K, V]):
    """Ayrık zincirlemeli hash tablosu.

    Python'un eşleme (mapping) arayüzünü taklit eder, böylece ``dict`` gibi
    kullanılabilir::

        table = HashTable[int, str]()
        table[3232235786] = "192.168.1.10"
        "x" in table
        len(table)
    """

    def __init__(self, capacity: int = _DEFAULT_CAPACITY) -> None:
        if capacity < 1:
            raise ValueError("capacity must be positive")
        self._capacity = _next_power_of_two(capacity)
        self._buckets: list[_Node[K, V] | None] = [None] * self._capacity
        self._size = 0
        self.resize_count = 0  # rapor için: kaç kez büyüdü

    # ------------------------------------------------------------ properties
    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def load_factor(self) -> float:
        return self._size / self._capacity

    # -------------------------------------------------------------- core API
    def _index(self, key: K) -> int:
        return hash_key(key) & (self._capacity - 1)

    def put(self, key: K, value: V) -> None:
        """Anahtar varsa değerini günceller, yoksa ekler. Ortalama O(1)."""
        index = self._index(key)
        node = self._buckets[index]
        while node is not None:
            if node.key == key:
                node.value = value
                return
            node = node.next
        # Zincirin başına ekle: O(1), sona kadar yürümeye gerek yok
        self._buckets[index] = _Node(key, value, self._buckets[index])
        self._size += 1
        if self.load_factor > _MAX_LOAD_FACTOR:
            self._resize(self._capacity * 2)

    def _find_node(self, key: K) -> _Node[K, V] | None:
        """Anahtarın düğümünü bulur; yoksa None. get ve __contains__ bunu paylaşır."""
        node = self._buckets[self._index(key)]
        while node is not None:
            if node.key == key:
                return node
            node = node.next
        return None

    def get(self, key: K, default: V | object = _MISSING) -> V:
        """Değeri döndürür; yoksa ``default`` ya da ``KeyError``. Ortalama O(1)."""
        node = self._find_node(key)
        if node is not None:
            return node.value
        if default is _MISSING:
            raise KeyError(key)
        return default  # type: ignore[return-value]

    def remove(self, key: K) -> V:
        """Anahtarı siler ve değerini döndürür; yoksa ``KeyError``. Ortalama O(1)."""
        index = self._index(key)
        prev: _Node[K, V] | None = None
        node = self._buckets[index]
        while node is not None:
            if node.key == key:
                if prev is None:  # silinen zincirin başıysa
                    self._buckets[index] = node.next
                else:  # ortadaysa: önceki düğümü bir sonrakine bağla
                    prev.next = node.next
                self._size -= 1
                return node.value
            prev, node = node, node.next
        raise KeyError(key)

    def _resize(self, new_capacity: int) -> None:
        """Tüm elemanları yeni kova dizisine yeniden dağıtır. O(n)."""
        old_buckets = self._buckets
        self._capacity = new_capacity
        self._buckets = [None] * new_capacity
        for head in old_buckets:
            node = head
            while node is not None:
                nxt = node.next
                index = self._index(node.key)  # yeni kapasiteyle yeni indeks
                node.next = self._buckets[index]  # düğümü yeniden kullan, kopyalama yok
                self._buckets[index] = node
                node = nxt
        self.resize_count += 1

    # ------------------------------------------------------ Pythonic interface
    def __setitem__(self, key: K, value: V) -> None:
        self.put(key, value)

    def __getitem__(self, key: K) -> V:
        return self.get(key)

    def __delitem__(self, key: K) -> None:
        self.remove(key)

    def __contains__(self, key: object) -> bool:
        return self._find_node(key) is not None  # type: ignore[arg-type]

    def __len__(self) -> int:
        return self._size

    def __iter__(self) -> Iterator[K]:
        for key, _ in self.items():
            yield key

    def items(self) -> Iterator[tuple[K, V]]:
        for head in self._buckets:
            node = head
            while node is not None:
                yield node.key, node.value
                node = node.next

    def values(self) -> Iterator[V]:
        for _, value in self.items():
            yield value

    def __repr__(self) -> str:
        return f"HashTable(size={self._size}, capacity={self._capacity})"

    # ----------------------------------------------------------- diagnostics
    def chain_lengths(self) -> list[int]:
        """Her kovadaki zincir uzunluğu. Raporda dağılımı göstermek için."""
        lengths = []
        for head in self._buckets:
            count, node = 0, head
            while node is not None:
                count += 1
                node = node.next
            lengths.append(count)
        return lengths


def _next_power_of_two(n: int) -> int:
    power = 1
    while power < n:
        power <<= 1
    return power
