"""Binary heap (priority queue), written from scratch.

Tam ikili ağaç, bir dizide saklanır; indeks i'deki düğüm için:
    sol çocuk = 2i + 1,  sağ çocuk = 2i + 2,  ebeveyn = (i - 1) // 2

Heap özelliği: her ebeveyn çocuklarından "önce gelir" (min-heap'te küçük).
Böylece en öncelikli eleman hep indeks 0'dadır.

* push  : sona ekle, yukarı kaydır (sift-up)      O(log n)
* pop   : kökü al, sonu köke taşı, aşağı kaydır    O(log n)
* peek  : O(1)
* heapify (diziden kurma): O(n)  — n kez push'tan (n log n) daha iyi

``key`` ile öncelik belirlenir; ``max_heap=True`` en büyüğü önce verir.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any, Generic, TypeVar

T = TypeVar("T")


def _identity(x: Any) -> Any:
    return x


class Heap(Generic[T]):
    def __init__(
        self,
        items: Iterable[T] = (),
        key: Callable[[T], Any] = _identity,
        max_heap: bool = False,
    ) -> None:
        self._key = key
        self._max = max_heap
        self._data: list[T] = list(items)
        self._heapify()

    def _before(self, a: T, b: T) -> bool:
        """a, b'den önce mi çıkmalı?"""
        ka, kb = self._key(a), self._key(b)
        return ka > kb if self._max else ka < kb

    # ------------------------------------------------------------------- API
    def push(self, item: T) -> None:
        self._data.append(item)
        self._sift_up(len(self._data) - 1)

    def pop(self) -> T:
        if not self._data:
            raise IndexError("pop from empty heap")
        top = self._data[0]
        last = self._data.pop()
        if self._data:
            self._data[0] = last
            self._sift_down(0)
        return top

    def peek(self) -> T:
        if not self._data:
            raise IndexError("peek from empty heap")
        return self._data[0]

    def pushpop(self, item: T) -> T:
        """Ekle ve en öncelikliyi çıkar, tek sift ile (top-k için)."""
        if self._data and self._before(self._data[0], item):
            item, self._data[0] = self._data[0], item
            self._sift_down(0)
        return item

    def __len__(self) -> int:
        return len(self._data)

    def __bool__(self) -> bool:
        return bool(self._data)

    # ------------------------------------------------------------- internals
    def _sift_up(self, i: int) -> None:
        data = self._data
        while i > 0:
            parent = (i - 1) // 2
            if not self._before(data[i], data[parent]):
                break
            data[i], data[parent] = data[parent], data[i]
            i = parent

    def _sift_down(self, i: int) -> None:
        data, n = self._data, len(self._data)
        while True:
            left, right, best = 2 * i + 1, 2 * i + 2, i
            if left < n and self._before(data[left], data[best]):
                best = left
            if right < n and self._before(data[right], data[best]):
                best = right
            if best == i:
                return
            data[i], data[best] = data[best], data[i]
            i = best

    def _heapify(self) -> None:
        # Yapraklar zaten tek başına heap; son iç düğümden köke doğru düzelt.
        for i in range(len(self._data) // 2 - 1, -1, -1):
            self._sift_down(i)


def top_k(items: Iterable[T], k: int, key: Callable[[T], Any] = _identity) -> list[T]:
    """En büyük k eleman, büyükten küçüğe. O(n log k) zaman, O(k) bellek.

    Fikir: boyutu k olan bir MIN-heap tut. Kök, şimdiye kadarki en iyi k'nın en
    zayıfıdır. Yeni eleman ondan iyiyse kökü at, yeniyi koy.
    Tümünü sıralamak O(n log n) olurdu; k << n iken bu çok daha ucuz.
    """
    if k <= 0:
        return []
    heap: Heap[T] = Heap(key=key)
    for item in items:
        if len(heap) < k:
            heap.push(item)
        else:
            heap.pushpop(item)
    result = []
    while heap:
        result.append(heap.pop())
    result.reverse()
    return result
