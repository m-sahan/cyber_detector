# Algoritma tasarımı: akış şemaları ve pseudocode

Akış şemaları Mermaid ile yazılmıştır; GitHub bu dosyayı açtığında şemaları
otomatik çizer. Pseudocode, koddaki adlandırmaları izler; ilgili dosya her
başlıkta belirtilmiştir.

---

## 1. Sistem akışı

```mermaid
flowchart TD
    A[Log kaynağı<br/>generator.py / events.csv] --> B[Olay oku<br/>Event.from_row]
    B --> C{Geçerli mi?<br/>IP, port, protokol}
    C -- hayır --> X[Reddet: ValueError]
    C -- evet --> D[IPTracker güncelle<br/>HashTable]
    D --> E[Her dedektör için process]
    E --> F1[Kara liste<br/>HashTable + IPTrie]
    E --> F2[İmza<br/>Aho-Corasick]
    E --> F3[Brute-force / Sel<br/>HashTable + Queue]
    E --> F4[Port tarama / DDoS<br/>TemporalGraph]
    F1 & F2 & F3 & F4 --> G{Alarm var mı?}
    G -- hayır --> B
    G -- evet --> H{Cooldown<br/>süresi geçti mi?}
    H -- hayır --> B
    H -- evet --> I[Alarmı Heap'e ekle<br/>önceliğe göre]
    I --> J[Arayüz: son alarmlar,<br/>top-k IP]
    J --> B
```

## 2. Tek bir olayın dedektörlerdeki yolu

```mermaid
flowchart LR
    E((Olay)) --> BL{src IP<br/>kara listede mi?}
    BL -- evet --> A1[BLACKLIST]
    E --> SG{payload içinde<br/>imza var mı?}
    SG -- evet --> A2[MALICIOUS_PAYLOAD]
    E --> BF{FAIL ve son 60 sn'de<br/>> 10 başarısız?}
    BF -- evet --> A3[BRUTE_FORCE]
    E --> PS{kaynağın son 10 sn'de<br/>≥ 20 farklı hedef:port?}
    PS -- evet --> A4[PORT_SCAN]
    E --> DD{dış kaynak ve hedefe son 5 sn'de<br/>≥ 50 farklı kaynak?}
    DD -- evet --> A5[DDOS]
```

---

## 3. Kayan pencere sayacı (`detect/sliding_window.py`)

```
ALGORİTMA SlidingWindowAdd(anahtar, t, W)
    // windows: HashTable  anahtar -> Queue(zaman damgaları)
    q ← windows.get(anahtar)
    EĞER q yoksa
        q ← yeni Queue
        windows[anahtar] ← q
    q.enqueue(t)
    // pencereden taşanları baştan at
    SÜRECE q.peek() ≤ t − W
        q.dequeue()
    DÖNDÜR q.uzunluk          // son W saniyedeki olay sayısı
```

Karmaşıklık: her zaman damgası bir kez eklenir, bir kez çıkarılır → amortize O(1).

```
ALGORİTMA BruteForceProcess(olay)
    EĞER olay.status ≠ FAIL İSE DÖNDÜR []
    sayı ← SlidingWindowAdd(olay.src_ip, olay.t, 60)
    EĞER sayı > 10 VE cooldown.allow(olay.src_ip, olay.t)
        DÖNDÜR [Alarm(BRUTE_FORCE, olay.src_ip, ...)]
    DÖNDÜR []
```

## 4. Hash tablosu ekleme ve büyüme (`ds/hash_table.py`)

```
ALGORİTMA Put(anahtar, değer)
    i ← hash(anahtar) AND (kapasite − 1)        // kapasite 2'nin kuvveti
    düğüm ← kovalar[i]
    SÜRECE düğüm ≠ NULL
        EĞER düğüm.anahtar = anahtar
            düğüm.değer ← değer ; DÖNDÜR
        düğüm ← düğüm.sonraki
    kovalar[i] ← YeniDüğüm(anahtar, değer, sonraki = kovalar[i])   // başa ekle
    boyut ← boyut + 1
    EĞER boyut / kapasite > 0,75
        Resize(2 · kapasite)

ALGORİTMA Resize(yeniKapasite)
    eski ← kovalar
    kovalar ← yeniKapasite uzunluğunda boş dizi
    HER düğüm İÇİN eski içindeki tüm zincirlerde
        i ← hash(düğüm.anahtar) AND (yeniKapasite − 1)
        düğüm.sonraki ← kovalar[i] ; kovalar[i] ← düğüm
```

## 5. Aho-Corasick (`ds/trie.py`)

```
ALGORİTMA Build()
    kök.fail ← kök
    HER çocuk İÇİN kök.çocukları
        çocuk.fail ← kök
        Q.enqueue(çocuk)
    SÜRECE Q boş değil                       // BFS: sığdan derine
        u ← Q.dequeue()
        HER (c, v) İÇİN u.çocukları
            f ← u.fail
            SÜRECE f ≠ kök VE c ∉ f.çocukları
                f ← f.fail
            v.fail ← f.çocukları[c] varsa ve v değilse onu, yoksa kök
            v.çıktı ← (v bir imzanın sonuysa {v.imza}) ∪ v.fail.çıktı
            Q.enqueue(v)

ALGORİTMA Search(metin)
    düğüm ← kök
    HER (i, c) İÇİN metin
        SÜRECE düğüm ≠ kök VE c ∉ düğüm.çocukları
            düğüm ← düğüm.fail                // geri sarmadan atla
        düğüm ← düğüm.çocukları[c] varsa o, yoksa kök
        HER imza İÇİN düğüm.çıktı
            RAPORLA (i − |imza| + 1, imza)
```

Karmaşıklık: Search O(m + z). `fail` geçişlerinin toplamı, ilerleme adımlarının
toplamını aşamaz; bu yüzden metin bir kez taranır.

## 6. En uzun önek eşleşmesi (`ds/ip_trie.py`)

```
ALGORİTMA LongestMatch(ip)              // ip: 32 bitlik tam sayı
    düğüm ← kök ; en_iyi ← kök.önek
    i ← 0'dan 31'e
        bit ← (ip >> (31 − i)) AND 1
        düğüm ← düğüm.çocuk[bit]
        EĞER düğüm = NULL İSE DUR
        EĞER düğüm.önek ≠ NULL İSE en_iyi ← düğüm.önek
    DÖNDÜR en_iyi
```

## 7. Zaman pencereli graf ve DDoS (`ds/graph.py`, `detect/graph_detectors.py`)

```
ALGORİTMA AddConnection(u, v, t)
    // pencereden düşen eski bağlantıları sil
    SÜRECE zamanKuyruğu boş değil VE zamanKuyruğu.peek().t ≤ t − W
        (_, a, b) ← zamanKuyruğu.dequeue()
        ağırlık[a][b] ← ağırlık[a][b] − 1
        EĞER ağırlık[a][b] = 0 İSE kenarı sil (çıkan[a] ve gelen[b] tablolarından)
    kenar ekle veya ağırlığını artır (u → v)
    zamanKuyruğu.enqueue((t, u, v))

ALGORİTMA DDoSProcess(olay)
    EĞER olay.src_ip iç ağda İSE DÖNDÜR []     // IPTrie, O(32)
    AddConnection(olay.src_ip, olay.dst_ip, olay.t)
    EĞER in_degree(olay.dst_ip) ≥ 50 VE cooldown.allow(olay.dst_ip, olay.t)
        DÖNDÜR [Alarm(DDOS, "*", olay.dst_ip, ...)]
    DÖNDÜR []
```

Port tarama aynı yapıyı ters yönde kullanır: `out_degree(kaynak) ≥ 20`.

## 8. Genişlik öncelikli arama (`ds/graph.py`)

```
ALGORİTMA BFS(başlangıç)
    ziyaret ← HashTable{başlangıç: doğru}
    Q ← Queue[başlangıç] ; sıra ← []
    SÜRECE Q boş değil
        u ← Q.dequeue() ; sıra.ekle(u)
        HER v İÇİN komşular(u)
            EĞER v ∉ ziyaret
                ziyaret[v] ← doğru ; Q.enqueue(v)
    DÖNDÜR sıra
```

Kullanım: DDoS alarmında hedefe bağlanan botnet üyelerini ve bağlı bileşenleri bulmak.

## 9. Heap ile top-k (`ds/heap.py`)

```
ALGORİTMA TopK(elemanlar, k)
    H ← boş MIN-heap
    HER x İÇİN elemanlar
        EĞER |H| < k
            H.push(x)
        DEĞİLSE EĞER x > H.peek()           // kökteki = şimdiki en iyi k'nın en zayıfı
            H.pushpop(x)                    // kökü at, x'i koy, aşağı kaydır
    sonuç ← H boşalana kadar pop            // küçükten büyüğe
    DÖNDÜR ters(sonuç)
```

Neden MIN-heap? En büyük k'yı tutarken atılacak aday her zaman bu k içindeki en
küçüktür; onu O(1)'de görmek için kökte olmalı. Karmaşıklık O(n log k).

```
ALGORİTMA SiftDown(i)                       // pop sonrası heap özelliğini onar
    DÖNGÜ
        sol ← 2i+1 ; sağ ← 2i+2 ; en ← i
        EĞER sol < n VE A[sol] önce gelir A[en]'den  İSE en ← sol
        EĞER sağ < n VE A[sağ] önce gelir A[en]'den  İSE en ← sağ
        EĞER en = i İSE DUR
        takas(A[i], A[en]) ; i ← en
```
