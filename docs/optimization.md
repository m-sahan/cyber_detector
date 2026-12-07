# Optimizasyon: port tarama dedektörü

## 1. Ölçüm: darboğaz nerede?

`cyber-detector detect --profile` ile 100.761 olayda dedektör başına süre ölçüldü.
Port tarama dedektörü toplam sürenin yaklaşık %60'ını harcıyordu; diğer beş
dedektörün toplamından fazla.

İlk tahmin Aho-Corasick'in (imza dedektörü) en yavaş olacağıydı. Ölçüm bu tahmini
yanlışladı: **tahmine göre değil, ölçüme göre optimize et.**

## 2. Teşhis: neden yavaş?

Python'un `cProfile` aracı ile fonksiyon düzeyinde profil çıkarıldı (100.761 olay):

| Fonksiyon | Çağrı sayısı | Kümülatif süre | Pay |
|---|---|---|---|
| `hash_key` | 1.591.407 | 2,96 sn | **%53** |
| `HashTable._find_node` | 1.187.992 | 2,93 sn | (hash_key dahil) |
| toplam | | 5,53 sn | |

*(cProfile her fonksiyon çağrısına ek yük bindirdiği için mutlak süreler normal
çalışmadan uzundur; oranlar anlamlıdır.)*

Sebep: graf düğümleri metindi (`"77.83.36.51"`, `"10.0.1.10:443"`). Her olayda
yaklaşık 16 HashTable erişimi oluyor ve her birinde metin, FNV-1a ile **karakter
karakter, saf Python döngüsünde** hash'leniyordu. Ayrıca her olayda
`f"{dst}:{port}"` ile yeni bir metin nesnesi oluşturuluyordu.

## 3. Değişiklik

1. **Tam sayı düğümler.** Kaynak düğüm = IP'nin 32 bitlik tam sayı hali.
   Hedef düğüm = `(hedef_IP << 16) | port`, yani 48 bitlik tek bir sayı:

   ```
   10.0.1.10 : 443   ->   00001010 00000000 00000001 00001010 | 00000001 10111011
                          └──────────── IP (32 bit) ─────────┘   └─ port (16) ─┘
   ```

   Tam sayının hash'i (Knuth çarpımsal) tek bir çarpma ve maskeleme işlemidir.

2. **IP dönüşümünü önbelleğe alma.** `Event`, doğrulama sırasında zaten
   `ip_to_int` çağırıyordu ama sonucu atıyordu. Artık sonuç `src_ip_int` /
   `dst_ip_int` alanlarında saklanıyor; tekrar hesaplanmıyor.

Algoritma ve karmaşıklık **değişmedi** (olay başına amortize O(1)); yalnızca
sabit katsayı küçüldü.

## 4. Doğrulama

* `test_optimized_port_scan_gives_identical_alerts`: eski ve yeni dedektör aynı
  veride **birebir aynı alarmları** üretiyor.
* Tüm test paketi geçiyor; `cyber-detector evaluate` hâlâ %100 precision/recall.
* Eski sürüm `bench/baselines.py` içinde `StringKeyPortScanDetector` olarak
  saklandı; öncesi/sonrası aynı makinede, aynı çalıştırmada ölçülebiliyor.

## 5. Sonuç

`python -m bench.run` -> `docs/results/portscan_optimization.csv` ve
`docs/figures/portscan_optimization.png`. Hızlanma, olay sayısından bağımsız
olarak sabit bir kat çıkıyor; bu da değişikliğin karmaşıklık sınıfını değil sabit
katsayıyı iyileştirdiğinin doğrulaması.

## Ders

> Önce ölç, sonra optimize et. Değişikliği bir test ile güvenceye al.
> Aynı ölçümü değişiklikten sonra tekrarla.
