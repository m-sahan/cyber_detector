"""Directed weighted graph on adjacency lists, plus a time-windowed variant.

Komşuluk listesi (adjacency list)
    Her düğüm için "kime bağlı?" listesi tutulur. Biz listeyi HashTable olarak
    tutuyoruz: ``out[u][v] = ağırlık``. Böylece "u -> v kenarı var mı?" O(1).
    Gelen kenarlar için ayrı bir ``in`` tablosu tutarız; giriş derecesi
    (in-degree) sorgusu da O(1) olur.

Neden matris değil?
    N düğüm için matris N² hücre ister. Ağ trafiğinde on binlerce IP olur ama
    her IP yalnızca birkaç hedefe bağlanır (seyrek graf). Liste O(V + E)
    bellek kullanır; matris O(V²). (12 Aralık'ta bunu ölçeceğiz.)

Karmaşıklık
    add_edge / remove_edge / has_edge / degree : O(1) ortalama
    bfs / connected_components                 : O(V + E)
"""

from __future__ import annotations

from collections.abc import Hashable, Iterator

from cyber_detector.ds.hash_table import HashTable
from cyber_detector.ds.queue import Queue

Node = Hashable  # düğüm: str ("10.0.0.5") ya da daha hızlısı int
_Adj = HashTable[Node, HashTable[Node, int]]


class Graph:
    def __init__(self) -> None:
        self._out: _Adj = HashTable()
        self._in: _Adj = HashTable()
        self._edges = 0

    # ---------------------------------------------------------------- edges
    def add_edge(self, u: Node, v: Node, weight: int = 1) -> None:
        """u -> v kenarını ekler; varsa ağırlığını artırır."""
        out_u = self._neighbors(self._out, u, create=True)
        if v in out_u:
            out_u[v] += weight
        else:
            out_u[v] = weight
            self._edges += 1
        self._neighbors(self._out, v, create=True)  # v de düğüm olarak var olsun
        in_v = self._neighbors(self._in, v, create=True)
        in_v[u] = out_u[v]

    def remove_edge(self, u: Node, v: Node) -> None:
        out_u = self._out.get(u, None)
        if out_u is None or v not in out_u:
            raise KeyError((u, v))
        out_u.remove(v)
        self._in[v].remove(u)
        self._edges -= 1

    def decrement_edge(self, u: Node, v: Node) -> None:
        """Ağırlığı 1 azaltır; 0 olursa kenarı siler."""
        out_u = self._out[u]
        if out_u[v] <= 1:
            self.remove_edge(u, v)
        else:
            out_u[v] -= 1
            self._in[v][u] = out_u[v]

    def has_edge(self, u: Node, v: Node) -> bool:
        out_u = self._out.get(u, None)
        return out_u is not None and v in out_u

    def weight(self, u: Node, v: Node) -> int:
        return self._out[u][v]

    # ---------------------------------------------------------------- queries
    def out_degree(self, u: Node) -> int:
        out_u = self._out.get(u, None)
        return 0 if out_u is None else len(out_u)

    def in_degree(self, v: Node) -> int:
        in_v = self._in.get(v, None)
        return 0 if in_v is None else len(in_v)

    def successors(self, u: Node) -> Iterator[Node]:
        out_u = self._out.get(u, None)
        return iter(()) if out_u is None else iter(out_u)

    def predecessors(self, v: Node) -> Iterator[Node]:
        in_v = self._in.get(v, None)
        return iter(()) if in_v is None else iter(in_v)

    def nodes(self) -> Iterator[Node]:
        return iter(self._out)

    @property
    def node_count(self) -> int:
        return len(self._out)

    @property
    def edge_count(self) -> int:
        return self._edges

    # -------------------------------------------------------------- traversal
    def _undirected_neighbors(self, u: Node) -> Iterator[Node]:
        yield from self.successors(u)
        yield from self.predecessors(u)

    def bfs(self, start: Node, directed: bool = True) -> list[Node]:
        """Genişlik öncelikli arama: start'tan ulaşılabilen düğümler, mesafe sırasıyla.

        ``directed=False`` ise kenar yönü yok sayılır (kim kiminle temas etti?).
        """
        if start not in self._out:
            return []
        visited: HashTable[Node, bool] = HashTable()
        visited[start] = True
        order: list[Node] = []
        queue: Queue[Node] = Queue()
        queue.enqueue(start)
        while not queue.is_empty():
            u = queue.dequeue()
            order.append(u)
            neighbors = self.successors(u) if directed else self._undirected_neighbors(u)
            for v in neighbors:
                if v not in visited:
                    visited[v] = True
                    queue.enqueue(v)
        return order

    def connected_components(self) -> list[list[Node]]:
        """Yön gözetmeksizin birbirine bağlı düğüm grupları. O(V + E)."""
        seen: HashTable[Node, bool] = HashTable()
        components: list[list[Node]] = []
        for node in self.nodes():
            if node in seen:
                continue
            component = self.bfs(node, directed=False)
            for n in component:
                seen[n] = True
            components.append(component)
        return components

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _neighbors(table: _Adj, node: Node, create: bool) -> HashTable[Node, int]:
        nbrs = table.get(node, None)
        if nbrs is None and create:
            nbrs = HashTable(capacity=4)
            table[node] = nbrs
        return nbrs  # type: ignore[return-value]

    def __repr__(self) -> str:
        return f"{type(self).__name__}(nodes={self.node_count}, edges={self.edge_count})"


class TemporalGraph(Graph):
    """Yalnızca son ``window_sec`` saniyedeki bağlantıları tutan graf.

    Her bağlantı (zaman, u, v) olarak bir kuyruğa da yazılır. Yeni bağlantı
    geldiğinde pencereden taşan eski bağlantılar kuyruğun başından çıkarılır
    ve kenar ağırlığı azaltılır. Kayan pencerenin graf versiyonu: derece
    sorguları her an "son W saniyede kaç farklı hedef/kaynak?" sorusunu
    cevaplar.
    """

    def __init__(self, window_sec: float) -> None:
        super().__init__()
        if window_sec <= 0:
            raise ValueError("window_sec must be positive")
        self.window = window_sec
        self._timeline: Queue[tuple[float, Node, Node]] = Queue()

    def add_connection(self, u: Node, v: Node, timestamp: float) -> None:
        self.expire(timestamp)
        self.add_edge(u, v)
        self._timeline.enqueue((timestamp, u, v))

    def expire(self, now: float) -> None:
        cutoff = now - self.window
        while not self._timeline.is_empty() and self._timeline.peek()[0] <= cutoff:
            _, u, v = self._timeline.dequeue()
            self.decrement_edge(u, v)
