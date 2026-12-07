"""Karşılaştırma yapıları da doğru olmalı: yanlış bir rakiple kıyaslama anlamsızdır."""

import random

from bench.baselines import AdjacencyMatrix, LinearTable, SortedArrayTable, naive_multi_search
from bench.run import bench_lookup

from cyber_detector.ds.graph import Graph
from cyber_detector.ds.trie import AhoCorasick


def test_tables_agree_with_dict():
    rng = random.Random(0)
    ref: dict[int, int] = {}
    lin, srt = LinearTable(), SortedArrayTable()
    for _ in range(2_000):
        k, v = rng.randint(0, 300), rng.randint(0, 9)
        ref[k] = v
        lin.put(k, v)
        srt.put(k, v)
    for k in range(-5, 310):
        assert lin.get(k) == ref.get(k) == srt.get(k)


def test_naive_search_agrees_with_aho_corasick():
    rng = random.Random(1)
    patterns = list({"".join(rng.choices("ab", k=rng.randint(1, 3))) for _ in range(8)})
    ac = AhoCorasick(patterns)
    for _ in range(100):
        text = "".join(rng.choices("ab", k=30))
        assert sorted(naive_multi_search(patterns, text)) == sorted(ac.search(text))


def test_matrix_agrees_with_adjacency_list():
    rng = random.Random(2)
    n = 40
    m, g = AdjacencyMatrix(n), Graph()
    for _ in range(150):
        a, b = rng.randrange(n), rng.randrange(n)
        m.add_edge(a, b)
        g.add_edge(str(a), str(b))
    for v in range(n):
        assert m.in_degree(v) == g.in_degree(str(v))
        assert m.out_degree(v) == g.out_degree(str(v))


def test_lookup_benchmark_smoke():
    rows = bench_lookup([200], lookups=20)
    assert len(rows) == 1 and rows[0][0] == 200
    assert all(isinstance(x, float) and x > 0 for x in rows[0][1:])


def test_optimized_port_scan_gives_identical_alerts():
    """Optimizasyon davranışı değiştirmemeli: eski ve yeni dedektör aynı alarmları üretmeli."""
    from bench.baselines import StringKeyPortScanDetector

    from cyber_detector.detect.graph_detectors import PortScanDetector
    from cyber_detector.generator import LogGenerator

    events = LogGenerator(seed=42).generate(10_000)
    old, new = StringKeyPortScanDetector(), PortScanDetector()
    old_alerts = [a for e in events for a in old.process(e)]
    new_alerts = [a for e in events for a in new.process(e)]
    assert old_alerts == new_alerts
    assert len(new_alerts) == 1
