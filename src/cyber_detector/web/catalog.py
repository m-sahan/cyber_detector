"""How each attack type is shown on screen: name, color, marker shape and the
data structure that catches it.

This is the single source of truth. The template embeds this list in the page as
JSON and the JavaScript reads it from there. Adding a type only touches this file
and ``config.SEVERITY``.

The colors were checked with the dataviz validator against the dark panel surface
(#0c1319): lightness band, chroma, color-blind separation and contrast. Each type
also has its own marker shape and a direct label, so color is never the only signal.
"""

from __future__ import annotations

# The order is fixed and follows severity. Colors are assigned by this order, so
# they never shift when a filter changes.
ATTACK_CATALOG: list[dict[str, str]] = [
    {
        "key": "BLACKLIST",
        "label": "Blacklist",
        "structure": "Hash table + CIDR trie",
        "color": "#3F86F7",
        "shape": "circle",
    },
    {
        "key": "MALICIOUS_PAYLOAD",
        "label": "Malicious payload",
        "structure": "Aho-Corasick trie",
        "color": "#E8650F",
        "shape": "square",
    },
    {
        "key": "DDOS",
        "label": "DDoS",
        "structure": "Graph (in-degree)",
        "color": "#14A3C0",
        "shape": "triangle",
    },
    {
        "key": "BRUTE_FORCE",
        "label": "Brute force",
        "structure": "Hash table + sliding-window queue",
        "color": "#9467F5",
        "shape": "diamond",
    },
    {
        "key": "PORT_SCAN",
        "label": "Port scan",
        "structure": "Graph (out-degree)",
        "color": "#C28F05",
        "shape": "plus",
    },
    {
        "key": "FLOOD",
        "label": "Request flood",
        "structure": "Hash table + sliding-window queue",
        "color": "#E83F68",
        "shape": "hexagon",
    },
]
