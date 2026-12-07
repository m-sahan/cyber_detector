import pytest

from cyber_detector.ds.graph import Graph, TemporalGraph


def test_add_edge_and_degrees():
    g = Graph()
    g.add_edge("a", "b")
    g.add_edge("a", "c")
    g.add_edge("d", "b")
    assert g.out_degree("a") == 2
    assert g.in_degree("b") == 2
    assert g.out_degree("b") == 0  # b düğüm olarak var ama çıkan kenarı yok
    assert g.node_count == 4
    assert g.edge_count == 3


def test_repeated_edge_increases_weight_not_degree():
    g = Graph()
    g.add_edge("a", "b")
    g.add_edge("a", "b")
    assert g.weight("a", "b") == 2
    assert g.out_degree("a") == 1
    assert g.edge_count == 1


def test_remove_and_decrement():
    g = Graph()
    g.add_edge("a", "b", weight=2)
    g.decrement_edge("a", "b")
    assert g.has_edge("a", "b")
    g.decrement_edge("a", "b")
    assert not g.has_edge("a", "b")
    assert g.in_degree("b") == 0
    with pytest.raises(KeyError):
        g.remove_edge("a", "b")


def test_bfs_order_directed_and_undirected():
    #   a -> b -> d
    #   a -> c
    #   e -> a
    g = Graph()
    for u, v in [("a", "b"), ("a", "c"), ("b", "d"), ("e", "a")]:
        g.add_edge(u, v)
    directed = g.bfs("a")
    assert directed[0] == "a"
    assert set(directed) == {"a", "b", "c", "d"}  # e'ye a'dan gidilemez
    assert directed.index("d") > directed.index("b")  # mesafe sırası
    assert set(g.bfs("a", directed=False)) == {"a", "b", "c", "d", "e"}
    assert g.bfs("unknown") == []


def test_connected_components():
    g = Graph()
    for u, v in [("a", "b"), ("b", "c"), ("x", "y")]:
        g.add_edge(u, v)
    components = sorted(sorted(c) for c in g.connected_components())
    assert components == [["a", "b", "c"], ["x", "y"]]


def test_temporal_graph_forgets_old_connections():
    g = TemporalGraph(window_sec=10)
    g.add_connection("a", "x", 0)
    g.add_connection("a", "y", 5)
    assert g.out_degree("a") == 2
    g.add_connection("a", "z", 12)  # t=0 kenarı düştü
    assert g.out_degree("a") == 2
    assert not g.has_edge("a", "x")
    g.expire(100)
    assert g.out_degree("a") == 0


def test_temporal_graph_keeps_edge_while_any_copy_is_fresh():
    g = TemporalGraph(window_sec=10)
    g.add_connection("a", "x", 0)
    g.add_connection("a", "x", 8)
    g.expire(12)  # t=0 kopyası düştü, t=8 hâlâ pencerede
    assert g.has_edge("a", "x")
    assert g.weight("a", "x") == 1
