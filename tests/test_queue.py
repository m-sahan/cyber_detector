import collections
import random

import pytest

from cyber_detector.ds.queue import Queue


def test_fifo_order():
    q = Queue[int]()
    for i in range(5):
        q.enqueue(i)
    assert [q.dequeue() for _ in range(5)] == [0, 1, 2, 3, 4]
    assert q.is_empty()


def test_peek_does_not_remove():
    q = Queue[str]()
    q.enqueue("a")
    assert q.peek() == "a"
    assert len(q) == 1


def test_empty_queue_raises():
    q = Queue[int]()
    with pytest.raises(IndexError):
        q.dequeue()
    with pytest.raises(IndexError):
        q.peek()


def test_wraparound_then_grow_keeps_order():
    # head'i dizinin ortasına taşı, sonra büyümeye zorla: sıra bozulmamalı.
    q = Queue[int](capacity=4)
    for i in range(4):
        q.enqueue(i)
    q.dequeue()
    q.dequeue()  # head = 2
    for i in range(4, 10):  # sona sarar, sonra büyür
        q.enqueue(i)
    assert list(q) == list(range(2, 10))


def test_matches_deque_under_random_operations():
    rng = random.Random(1)
    ours, ref = Queue[int](capacity=2), collections.deque()
    for _ in range(10_000):
        if rng.random() < 0.55 or not ref:
            x = rng.randint(0, 99)
            ours.enqueue(x)
            ref.append(x)
        else:
            assert ours.dequeue() == ref.popleft()
        assert len(ours) == len(ref)
    assert list(ours) == list(ref)
