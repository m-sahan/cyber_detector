import random

import pytest

from cyber_detector.ds.hash_table import HashTable, hash_key
from cyber_detector.event import ip_to_int


def test_put_and_get():
    t = HashTable[str, int]()
    t.put("a", 1)
    t["b"] = 2
    assert t.get("a") == 1
    assert t["b"] == 2
    assert len(t) == 2


def test_put_existing_key_overwrites_without_growing():
    t = HashTable[str, int]()
    t["x"] = 1
    t["x"] = 99
    assert t["x"] == 99
    assert len(t) == 1


def test_missing_key():
    t = HashTable[str, int]()
    with pytest.raises(KeyError):
        t["nope"]
    assert t.get("nope", 0) == 0
    assert "nope" not in t


def test_remove():
    t = HashTable[str, int]()
    t["a"], t["b"] = 1, 2
    assert t.remove("a") == 1
    assert "a" not in t
    assert len(t) == 1
    with pytest.raises(KeyError):
        t.remove("a")


def test_collisions_in_single_bucket():
    # Kapasite 1 ile başlayınca ilk eklemelerde her şey aynı kovaya düşer;
    # zincir üzerinde arama, ekleme ve silmeyi test eder.
    t = HashTable[int, int](capacity=1)
    keys = list(range(50))
    for k in keys:
        t[k] = k * 10
    for k in keys:
        assert t[k] == k * 10
    # Zincirin ortasından ve başından silme
    del t[25]
    del t[49]
    assert 25 not in t and 49 not in t
    assert len(t) == 48


def test_resize_keeps_every_element():
    t = HashTable[int, int](capacity=4)
    for k in range(1000):
        t[k] = k
    assert t.capacity >= 1000 / 0.75
    assert t.resize_count > 0
    assert all(t[k] == k for k in range(1000))


def test_load_factor_stays_bounded():
    t = HashTable[int, int]()
    for k in range(10_000):
        t[k] = k
        assert t.load_factor <= 0.75


def test_behaves_like_dict_under_random_operations():
    # "Referans uygulamayla karşılaştırma" testi: aynı rastgele işlemleri
    # dict'e ve bizim tabloya uygula, sonuçlar her adımda aynı olmalı.
    rng = random.Random(0)
    ours, reference = HashTable[int, int](), {}
    for _ in range(20_000):
        key = rng.randint(0, 500)
        op = rng.random()
        if op < 0.6:
            ours[key] = reference[key] = rng.randint(0, 1_000)
        elif op < 0.8 and key in reference:
            assert ours.remove(key) == reference.pop(key)
        else:
            assert (key in ours) == (key in reference)
    assert len(ours) == len(reference)
    assert dict(ours.items()) == reference


def test_iteration_yields_all_keys():
    t = HashTable[str, int]()
    for i, k in enumerate("abcdef"):
        t[k] = i
    assert sorted(t) == list("abcdef")
    assert sorted(t.values()) == list(range(6))


def test_hash_spreads_sequential_ips():
    # Ardışık IP'ler (10.0.0.1, 10.0.0.2, ...) kovalara dengeli dağılmalı.
    t = HashTable[int, int](capacity=1024)
    base = ip_to_int("10.0.0.0")
    for i in range(700):  # yük faktörü < 0.75, büyüme yok
        t[base + i] = i
    lengths = t.chain_lengths()
    assert max(lengths) <= 4


def test_hash_key_is_deterministic():
    assert hash_key("10.0.0.1") == hash_key("10.0.0.1")
    assert hash_key(42) == hash_key(42)
    assert 0 <= hash_key("anything") <= 0xFFFFFFFF


def test_invalid_capacity():
    with pytest.raises(ValueError):
        HashTable(capacity=0)
