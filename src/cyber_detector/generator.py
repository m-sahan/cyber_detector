"""Synthetic network log generator.

Normal trafiğin içine bilinen saldırı senaryoları yerleştirir ve iki dosya yazar:

* ``events.csv``        : zamana göre sıralı olaylar (sistemin girdisi)
* ``ground_truth.csv``  : hangi saldırının nereye yerleştirildiği (doğru cevaplar)

Ground truth sayesinde dedektörlerin doğruluğunu ölçebiliriz: tespit edilen
saldırılar ile yerleştirilenleri karşılaştırırız.

Kullanım::

    python -m cyber_detector.generator --events 10000 --seed 42 --out data
"""

from __future__ import annotations

import argparse
import csv
import random
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from cyber_detector import config
from cyber_detector.event import CSV_HEADER, Event

START_TIME = 1796115600.0  # 2026-12-01 09:00:00 UTC — sabit, böylece çıktı tekrarlanabilir

# --- Ağ topolojisi -----------------------------------------------------------
CLIENT_SUBNET = "10.0.0."  # iç ağdaki kullanıcılar: 10.0.0.1 - 10.0.0.200
SERVERS = {
    "web": "10.0.1.10",
    "ssh": "10.0.1.20",
    "db": "10.0.1.30",
}
NORMAL_PATHS = [
    "/",
    "/index.html",
    "/login",
    "/products",
    "/cart",
    "/api/items?page=2",
    "/static/app.js",
    "/static/style.css",
    "/search?q=laptop",
    "/profile",
]

# Saldırgan IP'leri kara listede DEĞİL (kara liste senaryosu hariç) — yoksa
# başka bir dedektör onları sırf kara listede oldukları için yakalar.
ATTACKER_IPS = {
    "BRUTE_FORCE": "91.240.118.7",
    "PORT_SCAN": "77.83.36.51",
    "MALICIOUS_PAYLOAD": "146.70.12.99",
}
BOTNET_PREFIX = "36.112."  # DDoS botnet'i: 36.112.x.y


@dataclass(frozen=True, slots=True)
class AttackRecord:
    """Yerleştirilen bir saldırının kaydı (ground truth)."""

    attack_type: str
    src_ip: str  # saldırgan (DDoS'ta: "*" — birçok kaynak)
    dst_ip: str
    start: float
    end: float


class LogGenerator:
    """Tohum (seed) verildiğinde her çalıştırmada birebir aynı veriyi üretir."""

    def __init__(
        self,
        seed: int = 42,
        duration_sec: float = 600.0,
        start_time: float = START_TIME,
    ) -> None:
        # start_time shifts the whole log in time. The default is fixed so files and
        # benchmarks stay reproducible; the web interface passes "now" instead.
        self.start_time = start_time
        self.rng = random.Random(seed)  # global random'a dokunmuyoruz: yan etki yok
        self.duration = duration_sec
        self.truth: list[AttackRecord] = []

    # ------------------------------------------------------------------ helpers
    def _time_in(self, start: float, length: float) -> float:
        # Milisaniyeye yuvarla: gerçek loglar da ms hassasiyetinde ve CSV'ye 3 ondalıkla
        # yazıyoruz. Yuvarlamazsak dosyadan okunan olay, üretilen olaydan farklı olur.
        return round(self.start_time + start + self.rng.uniform(0, length), 3)

    def _random_client(self) -> str:
        return CLIENT_SUBNET + str(self.rng.randint(1, 200))

    def _record(self, attack_type: str, src: str, dst: str, events: list[Event]) -> None:
        times = [e.timestamp for e in events]
        self.truth.append(AttackRecord(attack_type, src, dst, min(times), max(times)))

    # ----------------------------------------------------------- normal traffic
    def normal_traffic(self, count: int) -> list[Event]:
        """İç ağ kullanıcılarının olağan trafiği.

        Bilerek biraz "gürültü" ekliyoruz (arada şifre yanlış girme gibi):
        iyi bir dedektör bunlarda alarm VERMEMELİ. Yanlış alarm oranını
        ölçebilmemiz için bu gerekli.
        """
        events = []
        for _ in range(count):
            ts = self._time_in(0, self.duration)
            src = self._random_client()
            kind = self.rng.random()
            if kind < 0.70:  # web gezinme
                port = self.rng.choice([80, 443])
                path = self.rng.choice(NORMAL_PATHS)
                events.append(Event(ts, src, SERVERS["web"], port, "HTTP", path, "OK"))
            elif kind < 0.85:  # SSH girişi, %10 ihtimalle yanlış şifre
                status = "FAIL" if self.rng.random() < 0.10 else "OK"
                events.append(Event(ts, src, SERVERS["ssh"], 22, "SSH", "", status))
            else:  # veritabanı bağlantısı
                events.append(Event(ts, src, SERVERS["db"], 5432, "TCP", "", "OK"))
        return events

    # --------------------------------------------------------- attack scenarios
    def brute_force(self, at: float, attempts: int = 40, span: float = 30.0) -> list[Event]:
        """Tek IP, kısa sürede çok sayıda başarısız SSH girişi."""
        src, dst = ATTACKER_IPS["BRUTE_FORCE"], SERVERS["ssh"]
        events = [
            Event(self._time_in(at, span), src, dst, 22, "SSH", "", "FAIL") for _ in range(attempts)
        ]
        self._record("BRUTE_FORCE", src, dst, events)
        return events

    def port_scan(self, at: float, ports: int = 100, span: float = 5.0) -> list[Event]:
        """Tek kaynak, tek hedefin çok sayıda farklı portunu yokluyor."""
        src, dst = ATTACKER_IPS["PORT_SCAN"], SERVERS["web"]
        events = [
            Event(self._time_in(at, span), src, dst, port, "TCP", "", "FAIL")
            for port in range(1, ports + 1)
        ]
        self._record("PORT_SCAN", src, dst, events)
        return events

    def ddos(self, at: float, bots: int = 120, per_bot: int = 5, span: float = 3.0) -> list[Event]:
        """Çok sayıda farklı kaynak aynı hedefe aynı anda yükleniyor."""
        dst = SERVERS["web"]
        events = []
        for i in range(bots):
            bot = f"{BOTNET_PREFIX}{i // 250}.{i % 250 + 1}"
            events += [
                Event(self._time_in(at, span), bot, dst, 80, "HTTP", "/", "OK")
                for _ in range(per_bot)
            ]
        self._record("DDOS", "*", dst, events)
        return events

    def malicious_payload(self, at: float, requests: int = 15, span: float = 60.0) -> list[Event]:
        """İçinde saldırı imzası olan HTTP istekleri (SQLi, XSS, dizin gezme)."""
        src, dst = ATTACKER_IPS["MALICIOUS_PAYLOAD"], SERVERS["web"]
        payloads = [
            "/login?user=admin' OR 1=1 --",
            "/search?q=<script>alert(1)</script>",
            "/products?id=5 UNION SELECT password FROM users",
            "/static/../../etc/passwd",
            "/profile?img=x onerror=alert(document.cookie)",
        ]
        events = [
            Event(self._time_in(at, span), src, dst, 80, "HTTP", self.rng.choice(payloads), "OK")
            for _ in range(requests)
        ]
        self._record("MALICIOUS_PAYLOAD", src, dst, events)
        return events

    def blacklisted(self, at: float, span: float = 120.0) -> list[Event]:
        """Kara listedeki tek IP'den ve kara listedeki alt ağdan gelen trafik."""
        dst = SERVERS["web"]
        events = []
        exact_ip = config.BLACKLISTED_IPS[0]
        subnet_base = config.BLACKLISTED_SUBNETS[0].split("/")[0].rsplit(".", 1)[0]
        subnet_ip = f"{subnet_base}.{self.rng.randint(1, 254)}"
        for src in (exact_ip, subnet_ip):
            group = [
                Event(self._time_in(at, span), src, dst, 443, "HTTP", "/", "OK") for _ in range(3)
            ]
            self._record("BLACKLIST", src, dst, group)
            events += group
        return events

    # ------------------------------------------------------------------ public
    def generate(self, normal_count: int) -> list[Event]:
        """Normal trafiği üretir, saldırıları farklı anlara yerleştirir, zamana göre sıralar."""
        self.truth.clear()
        d = self.duration
        events = self.normal_traffic(normal_count)
        events += self.brute_force(at=d * 0.10)
        events += self.port_scan(at=d * 0.30)
        events += self.ddos(at=d * 0.50)
        events += self.malicious_payload(at=d * 0.65)
        events += self.blacklisted(at=d * 0.80)
        events.sort(key=lambda e: e.timestamp)
        return events


# ---------------------------------------------------------------------- I/O
def write_events(events: list[Event], path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(CSV_HEADER)
        writer.writerows(e.to_row() for e in events)


def read_events(path: Path) -> Iterator[Event]:
    """Olayları tek tek okur (generator). 1M satırlık dosya bile belleğe tamamen yüklenmez."""
    with path.open(newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        next(reader)  # başlık satırını atla
        for row in reader:
            yield Event.from_row(row)


def write_truth(records: list[AttackRecord], path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["attack_type", "src_ip", "dst_ip", "start", "end"])
        writer.writerows(
            [r.attack_type, r.src_ip, r.dst_ip, f"{r.start:.3f}", f"{r.end:.3f}"] for r in records
        )


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Sentetik ağ logu üret.")
    parser.add_argument("--events", type=int, default=10_000, help="normal olay sayısı")
    parser.add_argument("--seed", type=int, default=42, help="tekrarlanabilirlik için tohum")
    parser.add_argument("--duration", type=float, default=600.0, help="log süresi (saniye)")
    parser.add_argument("--out", type=Path, default=Path("data"), help="çıktı klasörü")
    args = parser.parse_args(argv)

    args.out.mkdir(parents=True, exist_ok=True)
    gen = LogGenerator(seed=args.seed, duration_sec=args.duration)
    events = gen.generate(args.events)
    write_events(events, args.out / "events.csv")
    write_truth(gen.truth, args.out / "ground_truth.csv")

    print(f"{len(events):,} events written  -> {args.out / 'events.csv'}")
    print(f"{len(gen.truth)} attack records -> {args.out / 'ground_truth.csv'}")


if __name__ == "__main__":
    main()
