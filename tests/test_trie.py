import random

import pytest

from cyber_detector.ds.ip_trie import IPTrie, parse_cidr
from cyber_detector.ds.trie import AhoCorasick, Trie
from cyber_detector.event import ip_to_int


# ------------------------------------------------------------------------- Trie
def test_insert_contains_prefix():
    t = Trie(["union select", "unicode", "drop table"])
    assert len(t) == 3
    assert "union select" in t
    assert "union" not in t  # önek, kelime değil
    assert t.starts_with("uni")
    assert not t.starts_with("xyz")


def test_duplicate_insert_counts_once():
    t = Trie(["abc", "abc"])
    assert len(t) == 1


def test_empty_pattern_rejected():
    with pytest.raises(ValueError):
        Trie([""])


def naive_find(patterns: list[str], text: str) -> set[tuple[int, str]]:
    """Referans: Python'un str.find'ı ile tüm eşleşmeler."""
    found = set()
    for p in patterns:
        i = text.find(p)
        while i != -1:
            found.add((i, p))
            i = text.find(p, i + 1)
    return found


def test_scan_finds_overlapping_patterns():
    patterns = ["he", "she", "his", "hers"]
    t = Trie(patterns)
    text = "ushers"
    assert set(t.scan(text)) == {(1, "she"), (2, "he"), (2, "hers")}


# ----------------------------------------------------------------- Aho-Corasick
def test_aho_corasick_classic_example():
    ac = AhoCorasick(["he", "she", "his", "hers"])
    assert set(ac.search("ushers")) == {(1, "she"), (2, "he"), (2, "hers")}


def test_aho_corasick_matches_naive_on_random_text():
    rng = random.Random(0)
    alphabet = "abc"
    patterns = list({"".join(rng.choices(alphabet, k=rng.randint(1, 4))) for _ in range(30)})
    ac = AhoCorasick(patterns)
    trie = Trie(patterns)
    for _ in range(200):
        text = "".join(rng.choices(alphabet, k=rng.randint(0, 40)))
        expected = naive_find(patterns, text)
        assert set(ac.search(text)) == expected
        assert set(trie.scan(text)) == expected


def test_aho_corasick_rebuilds_after_insert():
    ac = AhoCorasick(["abc"])
    assert list(ac.search("xabcx")) == [(1, "abc")]
    ac.insert("bcx")
    assert set(ac.search("xabcx")) == {(1, "abc"), (2, "bcx")}


# ----------------------------------------------------------------------- IPTrie
def test_parse_cidr_masks_host_bits():
    assert parse_cidr("10.1.2.3/8") == (ip_to_int("10.0.0.0"), 8)
    assert parse_cidr("1.2.3.4") == (ip_to_int("1.2.3.4"), 32)
    with pytest.raises(ValueError):
        parse_cidr("1.2.3.4/33")


def test_longest_prefix_wins():
    t = IPTrie()
    t.insert("10.0.0.0/8")
    t.insert("10.20.0.0/16")
    assert t.longest_match("10.20.5.5") == "10.20.0.0/16"
    assert t.longest_match("10.99.5.5") == "10.0.0.0/8"
    assert t.longest_match("11.0.0.1") is None


def test_boundaries():
    t = IPTrie()
    t.insert("185.220.101.0/24")
    assert "185.220.101.0" in t
    assert "185.220.101.255" in t
    assert "185.220.102.0" not in t
    assert "185.220.100.255" not in t


def test_single_host_and_default_route():
    t = IPTrie()
    t.insert("8.8.8.8/32")
    assert t.longest_match("8.8.8.8") == "8.8.8.8/32"
    assert t.longest_match("8.8.8.9") is None
    t.insert("0.0.0.0/0")
    assert t.longest_match("1.1.1.1") == "0.0.0.0/0"
    assert len(t) == 2
