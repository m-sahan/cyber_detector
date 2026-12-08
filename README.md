# Real-Time Cyberattack Detection System

A Data Structures course project. It reads a stream of network log events in real time and flags suspicious IP addresses and connections. The core data structures (hash table, trie, graph, heap, queue) are written from scratch.

![Dashboard](docs/figures/web_dashboard.png)

## What it detects

| Attack | How it is found | Data structure |
|---|---|---|
| Blacklisted IP or network | exact match, then longest-prefix match | Hash table + binary IP trie |
| Malicious payload (SQLi, XSS, path traversal) | every signature in one pass over the text | Trie + Aho-Corasick automaton |
| DDoS | many distinct sources hit one target | Graph (in-degree) |
| Brute-force login | too many failed logins from one IP in a time window | Hash table + queue (sliding window) |
| Port scan | one IP touches many distinct ports | Graph (out-degree) |
| Request flood | too many requests from one IP per second | Hash table + queue (sliding window) |

Alerts go into a heap, so the most severe one is always on top. Top talkers are found with our own heap in O(n log k).

## Quick start

Python 3.10 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,web]"

cyber-detector evaluate      # generate logs, detect, report precision and recall
cyber-detector demo          # live dashboard in the terminal
cyber-detector serve         # web interface at http://127.0.0.1:5001
```

Other commands:

```bash
cyber-detector generate --events 100000     # write synthetic logs to data/
cyber-detector detect --profile             # scan data/events.csv, time each detector
python -m bench.run --quick                 # benchmarks (drop --quick for the full run)
pytest                                      # tests
ruff check .                                # lint
```

## Web interface

`cyber-detector serve` starts a sign-in protected dashboard with a live alert timeline, an attack simulator for admins and a tools page that queries the blacklist and the payload scanner directly. Passwords come from `CYBER_ADMIN_PASSWORD` and `CYBER_ANALYST_PASSWORD`. If they are unset, random ones are printed once at start-up. On macOS port 5000 is taken by AirPlay, so the default is 5001.

Details, security notes and screenshots: [docs/web.md](docs/web.md).

## Project layout

```
src/cyber_detector/
├── ds/          data structures: hash_table, trie, ip_trie, graph, heap, queue
├── detect/      detection rules
├── web/         Flask dashboard (service layer, API, auth, simulator, tools)
├── engine.py    runs every detector over the event stream
├── generator.py synthetic logs with known attacks (ground truth)
├── config.py    thresholds, blacklist, signatures
└── cli.py       command line
tests/           unit and web tests
bench/           performance comparisons against standard-library baselines
data/            generated logs (not committed)
docs/            design notes, complexity analysis, benchmark results, figures
```

## Documentation

- [docs/algorithms.md](docs/algorithms.md): flow charts and pseudocode
- [docs/complexity.md](docs/complexity.md): time and space complexity of every structure
- [docs/optimization.md](docs/optimization.md): profiling and optimizing the port-scan detector
- [docs/web.md](docs/web.md): web interface and security notes
