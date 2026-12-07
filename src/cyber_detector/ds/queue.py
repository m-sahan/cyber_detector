"""FIFO queue on a circular (ring) buffer, written from scratch.

Neden Python ``list`` değil?
    ``list.pop(0)`` tüm elemanları bir sola kaydırır: O(n). Kayan pencerede
    her olayda baştan eleman çıkardığımız için bu kabul edilemez.

Halka tampon (ring buffer)
    Sabit boyutlu bir dizi ve iki işaretçi: ``head`` (ilk eleman) ve ``size``.
    Kuyruğun sonu ``(head + size) % capacity`` konumundadır. Eleman çıkarınca
    sadece ``head`` ilerler, hiçbir şey kaydırılmaz. Dizi dolunca kapasite
    iki katına çıkar.

Karmaşıklık: enqueue amortize O(1), dequeue O(1), peek O(1), bellek O(n).
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Generic, TypeVar

T = TypeVar("T")


class Queue(Generic[T]):
    def __init__(self, capacity: int = 8) -> None:
        if capacity < 1:
            raise ValueError("capacity must be positive")
        self._data: list[T | None] = [None] * capacity
        self._head = 0
        self._size = 0

    def enqueue(self, item: T) -> None:
        """Sona ekler. Amortize O(1)."""
        if self._size == len(self._data):
            self._grow()
        tail = (self._head + self._size) % len(self._data)
        self._data[tail] = item
        self._size += 1

    def dequeue(self) -> T:
        """Baştakini çıkarır ve döndürür. O(1). Boşsa IndexError."""
        if self._size == 0:
            raise IndexError("dequeue from empty queue")
        item = self._data[self._head]
        self._data[self._head] = None  # referansı bırak: çöp toplayıcı temizleyebilsin
        self._head = (self._head + 1) % len(self._data)
        self._size -= 1
        return item  # type: ignore[return-value]

    def peek(self) -> T:
        """Baştakini çıkarmadan döndürür. O(1)."""
        if self._size == 0:
            raise IndexError("peek from empty queue")
        return self._data[self._head]  # type: ignore[return-value]

    def _grow(self) -> None:
        """Kapasiteyi ikiye katlar; elemanları sırayla yeni dizinin başına dizer. O(n)."""
        old = self._data
        cap = len(old)
        self._data = [None] * (cap * 2)
        for i in range(self._size):
            self._data[i] = old[(self._head + i) % cap]
        self._head = 0

    def is_empty(self) -> bool:
        return self._size == 0

    def __len__(self) -> int:
        return self._size

    def __iter__(self) -> Iterator[T]:
        cap = len(self._data)
        for i in range(self._size):
            yield self._data[(self._head + i) % cap]  # type: ignore[misc]

    def __repr__(self) -> str:
        return f"Queue({list(self)})"
