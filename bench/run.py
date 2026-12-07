"""Performans karşılaştırmaları.

    python -m bench.run            # tam ölçüm (birkaç dakika)
    python -m bench.run --quick    # küçük boyutlar (hızlı deneme)

Çıktılar:
    docs/results/*.csv   ham ölçümler (rapordaki tablolar)
    docs/figures/*.png   grafikler (log-log ölçek)

Ölçüm yöntemi: her ölçüm ``repeat`` kez tekrarlanır ve EN İYİ süre alınır.
Ortalama değil minimum: ölçümdeki gürültü (başka programlar, çöp toplayıcı)
süreyi yalnızca UZATABİLİR, kısaltamaz; minimum gerçeğe en yakın olandır.
Python'un ``timeit`` modülü de aynı yaklaşımı önerir.
"""

from __future__ import annotations

import argparse
import csv
import gc
import random
import time
import tracemalloc
from collections.abc import Callable
from pathlib import Path

from bench.baselines import (
    AdjacencyMatrix,
    LinearTable,
    SortedArrayTable,
    StringKeyPortScanDetector,
    naive_multi_search,
)
from cyber_detector.detect.graph_detectors import PortScanDetector
from cyber_detector.ds.graph import Graph
from cyber_detector.ds.hash_table import HashTable
from cyber_detector.ds.heap import Heap, top_k
from cyber_detector.ds.trie import AhoCorasick, Trie
from cyber_detector.generator import LogGenerator

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "docs" / "results"
FIGURES = ROOT / "docs" / "figures"


def best_time(fn: Callable[[], object], repeat: int = 3) -> float:
    best = float("inf")
    for _ in range(repeat):
        gc.collect()
        t0 = time.perf_counter()
        fn()
        best = min(best, time.perf_counter() - t0)
    return best


def write_csv(name: str, header: list[str], rows: list[list[object]]) -> None:
    RESULTS.mkdir(parents=True, exist_ok=True)
    with (RESULTS / f"{name}.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


def print_table(title: str, header: list[str], rows: list[list[object]]) -> None:
    print(f"\n== {title}")
    print("  " + "".join(f"{h:>16}" for h in header))
    for r in rows:
        cells = [f"{c:>16,.3f}" if isinstance(c, float) else f"{c:>16,}" for c in r]
        print("  " + "".join(cells))


# --------------------------------------------------------------------- 1. lookup
def _lookup_row(n: int, lookups: int, rng: random.Random) -> list[object]:
    keys = rng.sample(range(2**32), n)
    pairs = [(k, True) for k in keys]
    # yarısı var olan, yarısı olmayan anahtarlar
    queries = rng.sample(keys, lookups // 2) + [rng.randrange(2**32) for _ in range(lookups // 2)]
    ht: HashTable[int, bool] = HashTable()
    for k in keys:
        ht[k] = True
    lin, srt = LinearTable(), SortedArrayTable()
    lin.build(pairs)
    srt.build(pairs)
    ref = dict(pairs)

    def timed(get: Callable[[int], object], repeat: int = 3) -> float:
        return best_time(lambda: [get(q) for q in queries], repeat) * 1e6 / lookups

    return [n, timed(lambda q: ht.get(q, None)), timed(lin.get, 1), timed(srt.get), timed(ref.get)]


def bench_lookup(sizes: list[int], lookups: int) -> list[list[object]]:
    """IP arama: HashTable vs sırasız liste vs sıralı dizi (+ dict referans).

    Sonuç: arama başına mikrosaniye.
    """
    rng = random.Random(0)
    return [_lookup_row(n, lookups, rng) for n in sizes]


# ------------------------------------------------------------------- 2. matching
ALPHABET = "abcdefghijklmnopqrstuvwxyz/?=&._-0123456789 '<>;"


def _matching_row(k: int, corpus: list[str], rng: random.Random) -> list[object]:
    sigs = list({"".join(rng.choices(ALPHABET, k=rng.randint(5, 15))) for _ in range(k)})
    trie, ac = Trie(sigs), AhoCorasick(sigs)
    ac.build()

    def timed(fn: Callable[[str], object], repeat: int = 3) -> float:
        return best_time(lambda: [fn(t) for t in corpus], repeat) * 1e3

    return [
        len(sigs),
        timed(lambda t: naive_multi_search(sigs, t), 1),
        timed(lambda t: list(trie.scan(t))),
        timed(lambda t: list(ac.search(t))),
        timed(lambda t: [s for s in sigs if s in t]),
    ]


def bench_matching(sig_counts: list[int], texts: int) -> list[list[object]]:
    """Çoklu imza arama: naif vs Trie taraması vs Aho-Corasick (+ str.in referans).

    Sonuç: toplam milisaniye (``texts`` adet 200 karakterlik metin).
    """
    rng = random.Random(1)
    corpus = ["".join(rng.choices(ALPHABET, k=200)) for _ in range(texts)]
    return [_matching_row(k, corpus, rng) for k in sig_counts]


# ---------------------------------------------------------------------- 3. graph
def _allocated(build: Callable[[], object]) -> tuple[object, int]:
    gc.collect()
    tracemalloc.start()
    obj = build()
    current, _ = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return obj, current


def _graph_row(v: int, avg_degree: int, rng: random.Random) -> list[object]:
    edges = [(rng.randrange(v), rng.randrange(v)) for _ in range(v * avg_degree)]

    def build_list() -> Graph:
        g = Graph()
        for a, b in edges:
            g.add_edge(str(a), str(b))
        return g

    def build_matrix() -> AdjacencyMatrix:
        m = AdjacencyMatrix(v)
        for a, b in edges:
            m.add_edge(a, b)
        return m

    g, list_mem = _allocated(build_list)
    m, matrix_mem = _allocated(build_matrix)
    assert isinstance(g, Graph) and isinstance(m, AdjacencyMatrix)
    names = [str(i) for i in range(v)]
    list_t = best_time(lambda: [g.in_degree(x) for x in names])
    matrix_t = best_time(lambda: [m.in_degree(i) for i in range(v)], repeat=1)
    return [v, list_mem / 1024, matrix_mem / 1024, list_t * 1e3, matrix_t * 1e3]


def bench_graph(node_counts: list[int], avg_degree: int = 5) -> list[list[object]]:
    """Komşuluk listesi vs matris: bellek (KB) ve tüm düğümlerin in-degree süresi (ms).

    Seyrek graf: E = V · avg_degree (gerçek ağ trafiği gibi).
    """
    rng = random.Random(2)
    return [_graph_row(v, avg_degree, rng) for v in node_counts]


# ----------------------------------------------------------------------- 4. top-k
def _topk_row(n: int, k: int, rng: random.Random) -> list[object]:
    data = [rng.random() for _ in range(n)]

    def full_heapsort() -> list[float]:
        h = Heap(data, max_heap=True)  # heapify O(n), sonra k değil n kez pop
        return [h.pop() for _ in range(len(h))][:k]

    return [
        n,
        best_time(lambda: top_k(data, k)) * 1e3,
        best_time(full_heapsort, repeat=1) * 1e3,
        best_time(lambda: sorted(data, reverse=True)[:k]) * 1e3,
    ]


def bench_topk(sizes: list[int], k: int = 10) -> list[list[object]]:
    """En büyük k: heap top-k O(n log k) vs heap ile tam sıralama O(n log n) (+ sorted referans).

    Sonuç: milisaniye.
    """
    rng = random.Random(3)
    return [_topk_row(n, k, rng) for n in sizes]


# ------------------------------------------------------------- 5. optimization
def _portscan_row(n: int) -> list[object]:
    events = LogGenerator(seed=42).generate(n)

    def timed(factory: Callable[[], object]) -> float:
        def run() -> None:
            det = factory()
            for e in events:
                det.process(e)  # type: ignore[attr-defined]

        return best_time(run) * 1e3

    return [len(events), timed(StringKeyPortScanDetector), timed(PortScanDetector)]


def bench_portscan(sizes: list[int]) -> list[list[object]]:
    """Port tarama dedektörü: metin anahtarlı graf (önce) vs tam sayı anahtarlı (sonra).

    Sonuç: dedektörün tüm olayları işleme süresi, ms.
    """
    return [_portscan_row(n) for n in sizes]


# ---------------------------------------------------------------------- figures
# Kategorik palet (sabit sırada): mavi, turuncu, su yeşili, sarı.
# Renk tek başına anlam taşımasın diye her seri ayrıca farklı işaretçi kullanır.
SERIES_STYLE = [
    ("#257de0", "o"),
    ("#f47230", "s"),
    ("#00b894", "^"),
    ("#f2a600", "D"),
]


def plot(
    name: str,
    title: str,
    xlabel: str,
    ylabel: str,
    x: list[float],
    series: list[tuple[str, list[float]]],
    reference_last: bool = True,
) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    FIGURES.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(7, 4.2), dpi=150)
    for i, (label, ys) in enumerate(series):
        color, marker = SERIES_STYLE[i]
        is_ref = reference_last and i == len(series) - 1
        ax.plot(
            x,
            ys,
            color=color,
            marker=marker,
            markersize=6,
            linewidth=2,
            linestyle="--" if is_ref else "-",
            label=label,
        )
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_title(title, fontsize=11, color="#191919", loc="left")
    ax.set_xlabel(xlabel, fontsize=9, color="#666666")
    ax.set_ylabel(ylabel, fontsize=9, color="#666666")
    ax.grid(True, which="major", color="#e6e6e6", linewidth=0.8)
    ax.tick_params(which="both", colors="#666666", labelsize=8)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color("#cccccc")
    ax.legend(fontsize=8, frameon=False, loc="upper left")
    ax.margins(x=0.05)
    fig.tight_layout()
    fig.savefig(FIGURES / f"{name}.png")
    plt.close(fig)


# ------------------------------------------------------------------------- main
def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--quick", action="store_true", help="küçük boyutlarla hızlı ölçüm")
    parser.add_argument("--no-plots", action="store_true", help="grafik çizme")
    args = parser.parse_args(argv)
    q = args.quick

    print("Ölçümler başlıyor (her satır birkaç saniye sürebilir)...")

    h = ["n", "HashTable", "Liste", "SıralıDizi", "dict(ref)"]
    r1 = bench_lookup([1_000, 5_000] if q else [1_000, 10_000, 100_000], lookups=500)
    print_table("IP arama — arama başına µs", h, r1)
    write_csv("lookup", h, r1)

    h2 = ["imza", "Naif", "TrieTarama", "AhoCorasick", "str.in(ref)"]
    r2 = bench_matching([10, 50] if q else [10, 100, 1_000], texts=100 if q else 300)
    print_table("Çoklu imza arama — toplam ms", h2, r2)
    write_csv("matching", h2, r2)

    h3 = ["V", "Liste_KB", "Matris_KB", "Liste_ms", "Matris_ms"]
    r3 = bench_graph([250, 500] if q else [500, 1_000, 2_000, 4_000])
    print_table("Graf — bellek (KB) ve tüm in-degree sorguları (ms)", h3, r3)
    write_csv("graph", h3, r3)

    h4 = ["n", "HeapTopK", "HeapTamSıralama", "sorted(ref)"]
    r4 = bench_topk([10_000, 50_000] if q else [10_000, 100_000, 1_000_000])
    print_table("En büyük 10 — ms", h4, r4)
    write_csv("topk", h4, r4)

    h5 = ["olay", "Önce_str_ms", "Sonra_int_ms"]
    r5 = bench_portscan([5_000, 20_000] if q else [10_000, 50_000, 100_000])
    print_table("Port tarama optimizasyonu — ms", h5, r5)
    for row in r5:
        print(f"  {row[0]:>10,} olay: {row[1] / row[2]:.2f}x hızlanma")
    write_csv("portscan_optimization", h5, r5)

    if not args.no_plots:
        plot(
            "lookup",
            "IP arama: arama başına süre",
            "kayıt sayısı (n)",
            "µs / arama",
            [r[0] for r in r1],
            [
                ("HashTable O(1)", [r[1] for r in r1]),
                ("Sırasız liste O(n)", [r[2] for r in r1]),
                ("Sıralı dizi O(log n)", [r[3] for r in r1]),
                ("dict (C, referans)", [r[4] for r in r1]),
            ],
        )
        plot(
            "matching",
            "Çoklu imza arama",
            "imza sayısı (k)",
            "toplam ms",
            [r[0] for r in r2],
            [
                ("Naif O(n·k·m)", [r[1] for r in r2]),
                ("Trie taraması O(n·m)", [r[2] for r in r2]),
                ("Aho-Corasick O(n)", [r[3] for r in r2]),
                ("str.in (C, referans)", [r[4] for r in r2]),
            ],
        )
        plot(
            "graph_memory",
            "Graf belleği (seyrek, E = 5V)",
            "düğüm sayısı (V)",
            "KB",
            [r[0] for r in r3],
            [
                ("Komşuluk listesi O(V+E)", [r[1] for r in r3]),
                ("Komşuluk matrisi O(V²)", [r[2] for r in r3]),
            ],
            reference_last=False,
        )
        plot(
            "graph_degree",
            "Tüm düğümlerin in-degree sorgusu",
            "düğüm sayısı (V)",
            "ms",
            [r[0] for r in r3],
            [
                ("Komşuluk listesi O(1)/sorgu", [r[3] for r in r3]),
                ("Komşuluk matrisi O(V)/sorgu", [r[4] for r in r3]),
            ],
            reference_last=False,
        )
        plot(
            "topk",
            "En büyük 10 elemanı bulma",
            "eleman sayısı (n)",
            "ms",
            [r[0] for r in r4],
            [
                ("Heap top-k O(n log k)", [r[1] for r in r4]),
                ("Heap ile tam sıralama O(n log n)", [r[2] for r in r4]),
                ("sorted (C, referans)", [r[3] for r in r4]),
            ],
        )
        plot(
            "portscan_optimization",
            "Port tarama dedektörü: optimizasyon öncesi / sonrası",
            "olay sayısı",
            "ms",
            [r[0] for r in r5],
            [
                ("Önce: metin anahtar", [r[1] for r in r5]),
                ("Sonra: tam sayı anahtar", [r[2] for r in r5]),
            ],
            reference_last=False,
        )
        print(f"\nGrafikler: {FIGURES}")
    print(f"Ham veriler: {RESULTS}")


if __name__ == "__main__":
    main()
