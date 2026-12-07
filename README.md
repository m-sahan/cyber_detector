# Real-Time Cyberattack Detection System

Data Structures dersi projesi. Ağ log akışını gerçek zamanlı işleyip şüpheli IP'leri ve
bağlantıları tespit eder. Ana veri yapıları (Hash Table, Trie, Graph, Heap) sıfırdan yazılmıştır.

## Tespit edilen saldırılar

| Saldırı | Veri yapısı |
|---|---|
| Brute-force giriş | Hash Table + Kuyruk (kayan pencere) |
| Port tarama | Graf (çıkan kenarlar) |
| DDoS | Graf (gelen kenarlar) |
| Zararlı içerik (SQLi, XSS…) | Trie |
| Kara liste IP / alt ağ | Hash Table + ikili Trie |

## Klasör yapısı

```
src/cyber_detector/
├── ds/          veri yapıları (hash_table, trie, ip_trie, graph, heap)
├── detect/      tespit kuralları
├── config.py    eşik değerleri
└── event.py     olay modeli
tests/           birim testleri
bench/           performans karşılaştırmaları
data/            üretilen log dosyaları (git'e eklenmez)
docs/            rapor ve diyagramlar
```

## Geliştirme ortamı

Python 3.10+ gerekir.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Komutlar

```bash
pytest                 # testleri çalıştır
pytest --cov           # testler + kapsama raporu
ruff check .           # kod kalitesi kontrolü
ruff format .          # kodu biçimlendir
```
