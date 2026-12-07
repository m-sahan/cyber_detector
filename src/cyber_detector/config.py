"""Tüm eşik değerleri tek yerde.

Raporda "eşikler parametre olarak ayarlanabilir" diyeceğiz; kodun geri kalanı
sayıları doğrudan yazmak yerine buradan okur.
"""

# --- Brute-force: aynı IP'den kısa sürede çok sayıda başarısız giriş ---
BRUTE_FORCE_WINDOW_SEC = 60  # kayan pencere uzunluğu (saniye)
BRUTE_FORCE_MAX_FAILS = 10  # pencere içinde izin verilen en fazla FAIL

# --- Port tarama: bir kaynak kısa sürede çok sayıda farklı porta bağlanıyor ---
PORT_SCAN_WINDOW_SEC = 10
PORT_SCAN_MIN_PORTS = 20

# --- DDoS: bir hedefe kısa sürede çok sayıda farklı kaynaktan istek ---
DDOS_WINDOW_SEC = 5
DDOS_MIN_SOURCES = 50

# --- İstek seli: tek IP'den saniyede çok fazla istek ---
FLOOD_WINDOW_SEC = 1
FLOOD_MAX_REQUESTS = 100

# --- İç ağ: DDoS sayımında hariç tutulur (çalışanların yoğun trafiği saldırı değildir) ---
INTERNAL_NETWORKS = ["10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12"]

# --- Zararlı içerik imzaları (Trie'ye eklenecek) ---
# Karşılaştırma büyük/küçük harf duyarsız yapılacak, bu yüzden hepsi küçük harf.
MALICIOUS_SIGNATURES = [
    "' or 1=1",
    "' or '1'='1",
    "union select",
    "drop table",
    "; --",
    "<script>",
    "javascript:",
    "onerror=",
    "../",
    "/etc/passwd",
    "cmd.exe",
    "; rm -rf",
]

# --- Kara liste ---
BLACKLISTED_IPS = [
    "203.0.113.66",
    "198.51.100.23",
]
BLACKLISTED_SUBNETS = [
    "185.220.101.0/24",  # örnek: bilinen kötü amaçlı çıkış düğümleri
    "45.155.205.0/24",
]

# --- Alarm şiddet puanları (alarm motorunda heap önceliği için) ---
SEVERITY = {
    "BLACKLIST": 9,
    "MALICIOUS_PAYLOAD": 8,
    "DDOS": 8,
    "BRUTE_FORCE": 7,
    "PORT_SCAN": 6,
    "FLOOD": 5,
}
