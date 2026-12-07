import heapq
import random

import pytest

from cyber_detector.ds.heap import Heap, top_k


def test_min_heap_pops_in_order():
    h = Heap([5, 3, 8, 1, 9, 2])
    assert [h.pop() for _ in range(6)] == [1, 2, 3, 5, 8, 9]


def test_max_heap_with_key():
    alerts = [("PORT_SCAN", 6), ("BLACKLIST", 9), ("FLOOD", 5), ("DDOS", 8)]
    h = Heap(alerts, key=lambda a: a[1], max_heap=True)
    assert h.peek() == ("BLACKLIST", 9)
    assert [h.pop()[0] for _ in range(4)] == ["BLACKLIST", "DDOS", "PORT_SCAN", "FLOOD"]


def test_empty_heap_raises():
    h = Heap()
    with pytest.raises(IndexError):
        h.pop()
    with pytest.raises(IndexError):
        h.peek()


def test_matches_heapq_under_random_operations():
    rng = random.Random(2)
    ours, ref = Heap(), []
    for _ in range(5_000):
        if rng.random() < 0.6 or not ref:
            x = rng.randint(0, 1000)
            ours.push(x)
            heapq.heappush(ref, x)
        else:
            assert ours.pop() == heapq.heappop(ref)
    assert len(ours) == len(ref)


def test_top_k():
    rng = random.Random(3)
    data = [rng.randint(0, 10_000) for _ in range(2_000)]
    assert top_k(data, 10) == sorted(data, reverse=True)[:10]
    assert top_k(data, 0) == []
    assert top_k([1, 2], 5) == [2, 1]


def test_top_k_with_key():
    counts = {"a": 5, "b": 50, "c": 1, "d": 20}
    assert top_k(counts.items(), 2, key=lambda kv: kv[1]) == [("b", 50), ("d", 20)]
