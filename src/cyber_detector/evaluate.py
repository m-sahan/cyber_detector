"""Tespit kalitesini ground truth ile ölçer.

Tanımlar (raporda kullanılacak):

* **TP (doğru pozitif):** yerleştirilen bir saldırı, doğru türde bir alarmla yakalandı.
* **FN (yanlış negatif):** yerleştirilen saldırı için hiç alarm yok (kaçırıldı).
* **FP (yanlış pozitif):** hiçbir saldırıya karşılık gelmeyen alarm (yanlış alarm).
* **Precision** = TP / (TP + FP)  — "alarm verdiğimizde ne sıklıkla haklıyız?"
* **Recall**    = TP / (TP + FN)  — "saldırıların ne kadarını yakaladık?"
* **Gecikme**   = alarm zamanı − saldırının başlangıcı  — "ne kadar gerçek zamanlı?"
"""

from __future__ import annotations

from dataclasses import dataclass

from cyber_detector.detect.alert import Alert
from cyber_detector.generator import AttackRecord

GRACE_SEC = 60.0  # saldırı bittikten sonra bu süre içindeki alarmlar da sayılır


def _matches(alert: Alert, truth: AttackRecord) -> bool:
    if alert.attack_type != truth.attack_type:
        return False
    if not truth.start - 1.0 <= alert.timestamp <= truth.end + GRACE_SEC:
        return False
    if truth.src_ip == "*":  # çok kaynaklı saldırı (DDoS): hedefe bak
        return alert.dst_ip == truth.dst_ip
    return alert.src_ip == truth.src_ip


@dataclass
class Evaluation:
    true_positives: int
    false_negatives: int
    false_positives: int
    latencies: list[float]
    missed: list[AttackRecord]
    false_alarms: list[Alert]

    @property
    def precision(self) -> float:
        detected = self.true_positives + self.false_positives
        return self.true_positives / detected if detected else 1.0

    @property
    def recall(self) -> float:
        total = self.true_positives + self.false_negatives
        return self.true_positives / total if total else 1.0

    @property
    def mean_latency(self) -> float:
        return sum(self.latencies) / len(self.latencies) if self.latencies else 0.0

    def summary(self) -> str:
        lines = [
            f"Yakalanan saldırı (TP) : {self.true_positives}",
            f"Kaçırılan (FN)         : {self.false_negatives}",
            f"Yanlış alarm (FP)      : {self.false_positives}",
            f"Precision              : {self.precision:.2%}",
            f"Recall                 : {self.recall:.2%}",
            f"Ortalama gecikme       : {self.mean_latency:.2f} sn",
        ]
        lines += [f"  KAÇIRILDI: {m.attack_type} {m.src_ip} -> {m.dst_ip}" for m in self.missed]
        lines += [
            f"  YANLIŞ ALARM: {a.attack_type} {a.src_ip} ({a.detail})" for a in self.false_alarms
        ]
        return "\n".join(lines)


def evaluate(alerts: list[Alert], truth: list[AttackRecord]) -> Evaluation:
    """Her saldırı için ilk eşleşen alarmı bulur; eşleşmeyen alarmlar yanlış alarmdır."""
    used = [False] * len(alerts)
    latencies: list[float] = []
    missed: list[AttackRecord] = []
    ordered = sorted(range(len(alerts)), key=lambda i: alerts[i].timestamp)

    for record in truth:
        hit = next((i for i in ordered if not used[i] and _matches(alerts[i], record)), None)
        if hit is None:
            missed.append(record)
        else:
            used[hit] = True
            latencies.append(alerts[hit].timestamp - record.start)

    # Aynı saldırıya ait ek alarmlar (ör. cooldown sonrası tekrar) yanlış alarm sayılmaz.
    false_alarms = [
        a for i, a in enumerate(alerts) if not used[i] and not any(_matches(a, r) for r in truth)
    ]
    return Evaluation(
        true_positives=len(truth) - len(missed),
        false_negatives=len(missed),
        false_positives=len(false_alarms),
        latencies=latencies,
        missed=missed,
        false_alarms=false_alarms,
    )
