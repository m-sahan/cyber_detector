"""Trie (prefix tree) and Aho-Corasick multi-pattern matcher, written from scratch.

Trie
----
Her düğüm bir karakteri temsil eder; kökten bir düğüme giden yol bir öneki
oluşturur. Ortak önekleri olan kelimeler aynı yolu paylaşır::

    imzalar: "union select", "unicode"      kök
                                              └─u─n─i─┬─o─n─ ... "union select"
                                                      └─c─o─d─e   "unicode"

* insert / contains / starts_with : O(L)  (L = kelime uzunluğu, kelime sayısından bağımsız)

Metin içinde arama (naif Trie taraması)
    Metnin her konumundan başlayıp Trie'de yürü: O(n · L_max).

Aho-Corasick
------------
Trie'ye "başarısızlık bağlantıları" (failure links) ekler: bir karakter
eşleşmediğinde kökten yeniden başlamak yerine, o ana kadar okunanın en uzun
son ekinin (suffix) aynı zamanda bir imzanın öneki olduğu düğüme atlar.
Böylece metin **tek geçişte** taranır.

* build  : O(toplam imza uzunluğu)
* search : O(n + eşleşme sayısı)  — imza sayısından bağımsız

Çocuk bağlantıları için kendi HashTable'ımızı kullanırız; anahtar karakterin
kod noktasıdır (``ord``), çünkü tamsayı hash'i metin hash'inden ucuzdur.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator

from cyber_detector.ds.hash_table import HashTable
from cyber_detector.ds.queue import Queue


class _TrieNode:
    __slots__ = ("children", "word", "fail", "output")

    def __init__(self) -> None:
        self.children: HashTable[int, _TrieNode] = HashTable(capacity=2)
        self.word: str | None = None  # bu düğümde biten imza (yoksa None)
        self.fail: _TrieNode | None = None  # Aho-Corasick başarısızlık bağlantısı
        self.output: list[str] = []  # bu düğümde biten tüm imzalar (fail zinciri dahil)


class Trie:
    def __init__(self, words: Iterable[str] = ()) -> None:
        self.root = _TrieNode()
        self._size = 0
        for w in words:
            self.insert(w)

    def insert(self, word: str) -> None:
        if not word:
            raise ValueError("empty pattern")
        node = self.root
        for ch in word:
            nxt = node.children.get(ord(ch), None)
            if nxt is None:
                nxt = _TrieNode()
                node.children[ord(ch)] = nxt
            node = nxt
        if node.word is None:
            self._size += 1
        node.word = word

    def _walk(self, prefix: str) -> _TrieNode | None:
        node = self.root
        for ch in prefix:
            node = node.children.get(ord(ch), None)
            if node is None:
                return None
        return node

    def contains(self, word: str) -> bool:
        node = self._walk(word)
        return node is not None and node.word is not None

    def starts_with(self, prefix: str) -> bool:
        return self._walk(prefix) is not None

    def __len__(self) -> int:
        return self._size

    def __contains__(self, word: object) -> bool:
        return isinstance(word, str) and self.contains(word)

    def scan(self, text: str) -> Iterator[tuple[int, str]]:
        """Naif tarama: her konumdan Trie'de yürü. (başlangıç, imza) üretir. O(n·L)."""
        for start in range(len(text)):
            node = self.root
            for i in range(start, len(text)):
                node = node.children.get(ord(text[i]), None)
                if node is None:
                    break
                if node.word is not None:
                    yield start, node.word


class AhoCorasick(Trie):
    """Trie + başarısızlık bağlantıları: tek geçişte çoklu imza araması."""

    def __init__(self, words: Iterable[str] = ()) -> None:
        super().__init__(words)
        self._built = False

    def insert(self, word: str) -> None:
        super().insert(word)
        self._built = False  # yeni imza eklendi: bağlantılar yeniden kurulmalı

    def build(self) -> None:
        """Başarısızlık bağlantılarını genişlik öncelikli (BFS) olarak kurar.

        BFS şart: bir düğümün bağlantısı, kendisinden daha sığ bir düğüme
        gider; o düğümün bağlantısı önceden hesaplanmış olmalı.
        """
        root = self.root
        root.fail = root
        root.output = []
        queue: Queue[_TrieNode] = Queue()
        for _, child in root.children.items():
            child.fail = root
            child.output = [child.word] if child.word else []
            queue.enqueue(child)

        while not queue.is_empty():
            node = queue.dequeue()
            for code, child in node.children.items():
                # Ebeveynin bağlantı zincirinde, bu karakterle devam edebilen ilk düğümü bul
                f = node.fail
                while f is not root and code not in f.children:
                    f = f.fail
                target = f.children.get(code, None)
                child.fail = target if target is not None and target is not child else root
                # Bu düğümde biten imzalar + bağlantının ucunda bitenler (kısa son ekler)
                child.output = ([child.word] if child.word else []) + child.fail.output
                queue.enqueue(child)
        self._built = True

    def search(self, text: str) -> Iterator[tuple[int, str]]:
        """Tek geçişte tüm eşleşmeler: (başlangıç, imza). O(n + eşleşme)."""
        if not self._built:
            self.build()
        root = self.root
        node = root
        for i, ch in enumerate(text):
            code = ord(ch)
            while node is not root and code not in node.children:
                node = node.fail
            node = node.children.get(code, root)
            for word in node.output:
                yield i - len(word) + 1, word
