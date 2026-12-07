# Karmaşıklık analizi

Gösterim:

| Sembol | Anlamı |
|---|---|
| n | yapıdaki eleman sayısı |
| L | bir kelimenin / imzanın uzunluğu |
| m | taranan metnin (istek içeriğinin) uzunluğu |
| z | bir metindeki eşleşme sayısı |
| S | tüm imzaların toplam uzunluğu |
| V, E | graftaki düğüm ve kenar sayısı |
| k | top-k'daki k |
| W | bir zaman penceresine düşen olay sayısı |
| U | farklı IP sayısı |

"Amortize" ifadesi: tek bir işlem bazen pahalı olabilir (ör. yeniden
boyutlandırma), ama uzun bir işlem dizisinde işlem başına ortalama maliyet
belirtilen değerdir.

---

## 1. Veri yapıları

### HashTable (ayrık zincirleme, `ds/hash_table.py`)

| İşlem | Ortalama | En kötü | Not |
|---|---|---|---|
| `put` | O(1) amortize | O(n) | yük faktörü > 0,75 olunca kapasite 2 katına çıkar |
| `get` / `contains` | O(1) | O(n) | en kötü durum: tüm anahtarlar aynı kovada |
| `remove` | O(1) | O(n) | |
| `_resize` | O(n) | O(n) | nadiren; her ekleme başına amortize O(1) |
| iterasyon | O(n + kapasite) | | |
| **Bellek** | **O(n)** | | kapasite ≤ n / 0,375 (büyümeden hemen sonra) |

Neden ortalama O(1)? Yük faktörü α = n / kapasite ≤ 0,75 tutulur. İyi dağıtan
bir hash fonksiyonu ile başarılı bir aramada beklenen karşılaştırma sayısı
1 + α/2 ≤ 1,375'tir ve n'den bağımsızdır. Ölçüm: 200.000 rastgele IP'de dolu kovalarda ortalama zincir 1,2,
en uzun zincir 6.

### Queue (halka tampon, `ds/queue.py`)

| İşlem | Zaman | Not |
|---|---|---|
| `enqueue` | O(1) amortize | dizi dolunca 2 katına büyür: O(n) |
| `dequeue` / `peek` | O(1) | hiçbir eleman kaydırılmaz |
| **Bellek** | **O(n)** | |

Karşılaştırma: Python `list.pop(0)` O(n)'dir (tüm elemanlar sola kayar).

### Trie ve Aho-Corasick (`ds/trie.py`)

| İşlem | Zaman | Not |
|---|---|---|
| `insert` | O(L) | |
| `contains` / `starts_with` | O(L) | kayıtlı kelime sayısından bağımsız |
| naif Trie taraması (`scan`) | O(m · L_max) | her konumdan başlayarak yürür |
| Aho-Corasick `build` | O(S) | BFS ile her düğüme bir kez uğranır |
| Aho-Corasick `search` | **O(m + z)** | **imza sayısından bağımsız** |
| **Bellek** | **O(S)** | düğüm sayısı ≤ toplam imza uzunluğu |

Karşılaştırma: k imzanın her birini metinde ayrı ayrı aramak O(m · k · L).

### IPTrie (ikili trie, `ds/ip_trie.py`)

| İşlem | Zaman | Not |
|---|---|---|
| `insert(cidr)` | O(önek uzunluğu) ≤ O(32) | |
| `longest_match(ip)` | O(32) = **O(1)** | kara listedeki blok sayısından bağımsız |
| **Bellek** | O(B · 32) | B: blok sayısı (ortak önekler paylaşılır) |

Karşılaştırma: bir /8 bloğunu HashTable'a adres adres koymak 16.777.216 kayıt
demektir; Trie'de tek düğümdür.

### Graph (komşuluk listesi, `ds/graph.py`)

| İşlem | Zaman | Not |
|---|---|---|
| `add_edge` / `remove_edge` / `has_edge` | O(1) ortalama | komşular HashTable'da |
| `out_degree` / `in_degree` | O(1) | ayrı gelen-kenar tablosu sayesinde |
| `bfs` | O(V + E) | her düğüm ve kenar bir kez |
| `connected_components` | O(V + E) | |
| **Bellek** | **O(V + E)** | |

`TemporalGraph.add_connection`: O(1) amortize. Her bağlantı zaman kuyruğuna bir
kez girer ve bir kez çıkar.

Karşılaştırma (komşuluk matrisi): bellek O(V²), `has_edge` O(1),
derece sorgusu O(V).

### Heap (ikili yığın, `ds/heap.py`)

| İşlem | Zaman | Not |
|---|---|---|
| `push` | O(log n) | sift-up: ağacın yüksekliği kadar |
| `pop` | O(log n) | sift-down |
| `peek` | O(1) | |
| `heapify` (diziden kurma) | O(n) | n kez push O(n log n) olurdu |
| `top_k` | **O(n log k)** zaman, O(k) bellek | k boyutlu min-heap |
| **Bellek** | **O(n)** | |

Karşılaştırma: tümünü sıralayıp ilk k'yı almak O(n log n).

---

## 2. Dedektörler: olay başına maliyet

| Dedektör | Kullanılan yapılar | Olay başına zaman | Bellek |
|---|---|---|---|
| IPTracker | HashTable | O(1) | O(U) |
| BlacklistDetector | HashTable + IPTrie | O(1) + O(32) = O(1) | O(kara liste) |
| SignatureDetector | Aho-Corasick | O(m + z) | O(S) |
| BruteForceDetector | HashTable + Queue | O(1) amortize | O(U + W) |
| FloodDetector | HashTable + Queue | O(1) amortize | O(U + W) |
| PortScanDetector | TemporalGraph | O(1) amortize | O(W) |
| DDoSDetector | TemporalGraph + IPTrie | O(1) amortize | O(W) |
| Alarm motoru | Heap | O(log A) alarm başına | O(A) |

## 3. Tüm sistem

* **Olay başına:** O(m). İçerik taraması dışındaki her adım sabit (amortize) zamandır.
  m, isteğin uzunluğudur ve olay sayısından bağımsızdır.
* **N olayın tamamı:** O(N · m̄) = **O(N)** (m̄: ortalama içerik uzunluğu).
* **Bellek:** O(U + W + S). Pencereden düşen olaylar silindiği için bellek toplam
  olay sayısıyla değil, **pencere içindeki** olay sayısıyla büyür. Gerçek zamanlı
  (sonsuz akış) bir sistem için bu şarttır.

Ölçümle doğrulama (M1): olay sayısı 10.761'den 100.761'e (9,4 kat) çıktığında port
tarama dedektörünün süresi 70 ms'den 680 ms'ye (9,7 kat) çıktı; doğrusal davranış
teoriyle uyumlu.

---

## 4. Teori ile ölçüm karşılaştırması

Ölçüm ortamı: MacBook Air (M1, 2020), 8 GB, Python 3.13.6. Ayrıntı: `docs/results/`.

| Karşılaştırma | Teori | Ölçüm (girdi 100 kat büyüdüğünde) | Uyumlu mu? |
|---|---|---|---|
| HashTable arama | O(1) | 0,40 → 0,46 µs (**1,2×**) | ✅ |
| Sıralı dizi arama | O(log n) | 1,01 → 1,94 µs (1,9×) | ✅ (log 100k / log 1k ≈ 1,7) |
| Sırasız liste arama | O(n) | 26 → 2.625 µs (**100×**) | ✅ |
| Naif imza arama (k: 10 → 1000) | O(k) | 35 → 3.541 ms (**100×**) | ✅ |
| Aho-Corasick (k: 10 → 1000) | k'dan bağımsız | 25 → 48 ms (1,9×) | ✅ (önbellek etkisiyle hafif artış) |
| Matris derece sorgusu (V: 500 → 4000, 8×) | O(V²) toplam | 15 → 997 ms (**66×**) | ✅ (8² = 64) |
| Liste derece sorgusu (V: 500 → 4000, 8×) | O(V) toplam | 0,33 → 2,97 ms (9×) | ✅ |

**Sabit katsayının etkisi** (Big-O'nun söylemediği):

* Küçük graflarda (V < ~1.500) matris listeden **az** bellek kullanıyor: matris
  hücre başına 1 bayt, liste her düğüm için iki HashTable nesnesi taşıyor.
  Asimptotik üstünlük yalnızca kesişme noktasından sonra görünür.
* C ile yazılmış `sorted` (O(n log n)), saf Python `top_k`'dan (O(n log k)) M1'de
  hâlâ hızlı, ama fark n büyüdükçe kapanıyor: 2,3× → 1,8× → 1,3×.
* Port tarama optimizasyonu karmaşıklığı değiştirmeden 3,4 kat hızlandırdı
  (`docs/optimization.md`).
