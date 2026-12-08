"""Canlı terminal panosu: log'u hızlandırılmış "gerçek zaman"da yeniden oynatır.

Neden yeniden oynatma (replay)?
    Gerçek ağ trafiğini dinlemek bu projenin kapsamı dışında. Bunun yerine
    kaydedilmiş log'daki zaman damgalarına sadık kalarak olayları sırayla
    motora veriyoruz. ``speed=20`` ise 10 dakikalık log 30 saniyede akar.
    Motor için fark yoktur: olayları yine tek tek, geldiği sırada işler.

Tasarım: çizim (``render``) ile döngü (``run_demo``) ayrıdır. ``render`` saf
bir fonksiyondur (aynı girdi -> aynı metin), bu yüzden test edilebilir.
Yalnızca standart kütüphane kullanılır: ANSI kaçış kodları ile renk ve ekran
temizleme. ``NO_COLOR`` ortam değişkeni ya da terminal olmayan çıktıda renk
kapatılır.
"""

from __future__ import annotations

import os
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import TextIO

from cyber_detector.engine import DetectionEngine
from cyber_detector.event import Event

CLEAR = "\033[2J\033[H"
_COLORS = {"red": "31", "yellow": "33", "green": "32", "cyan": "36", "dim": "2", "bold": "1"}


def _paint(text: str, color: str, enabled: bool) -> str:
    return f"\033[{_COLORS[color]}m{text}\033[0m" if enabled else text


def _severity_color(severity: int) -> str:
    return "red" if severity >= 8 else "yellow" if severity >= 6 else "cyan"


def _clock(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%H:%M:%S")


@dataclass
class DemoState:
    sim_time: float
    start_time: float
    end_time: float
    processed: int
    total: int
    events_per_sec: float  # simülasyon saatine göre son yenilemedeki hız
    engine: DetectionEngine


def render(state: DemoState, color: bool = True, width: int = 78) -> str:
    """Panonun tamamını tek bir metin olarak üretir."""
    eng = state.engine
    lines: list[str] = []
    title = " REAL-TIME CYBERATTACK DETECTION SYSTEM "
    lines.append(_paint(title.center(width, "═"), "bold", color))

    # --- durum satırı ve ilerleme çubuğu
    span = max(state.end_time - state.start_time, 1e-9)
    ratio = min(max((state.sim_time - state.start_time) / span, 0.0), 1.0)
    bar_len = width - 20
    filled = int(bar_len * ratio)
    bar = "█" * filled + "░" * (bar_len - filled)
    lines.append(
        f" Clock {_clock(state.sim_time)}  │  Events {state.processed:>8,}/{state.total:,}"
        f"  │  {state.events_per_sec:>6,.0f} events/s  │  Alerts {len(eng.history)}"
    )
    lines.append(f" [{bar}] {ratio:4.0%}")
    lines.append("")

    # --- son alarmlar (en yeni üstte)
    lines.append(_paint(" LATEST ALERTS", "bold", color))
    recent = eng.history[-8:][::-1]
    if not recent:
        lines.append(_paint("   no alerts yet — traffic is normal", "green", color))
    for a in recent:
        sev = _paint(f"[{a.severity}]", _severity_color(a.severity), color)
        lines.append(
            f"   {_clock(a.timestamp)} {sev} {a.attack_type:<18} {a.src_ip:<16} → {a.dst_ip:<11}"
        )
        lines.append(_paint(f"            {a.detail}", "dim", color))
    lines.append("")

    # --- en aktif IP'ler (heap tabanlı top-k)
    lines.append(_paint(" TOP 5 ACTIVE IPS", "bold", color))
    alerted = {a.src_ip for a in eng.history}
    for ip, s in eng.top_talkers(5):
        mark = _paint(" ⚠", "red", color) if ip in alerted else ""
        lines.append(f"   {ip:<16} {s.requests:>7,} requests  {s.fails:>5} failed{mark}")
    lines.append("═" * width)
    return "\n".join(lines)


def run_demo(
    events: Sequence[Event],
    speed: float = 20.0,
    refresh_sec: float = 0.25,
    out: TextIO = sys.stdout,
    sleep: Callable[[float], None] = time.sleep,
    color: bool | None = None,
) -> DetectionEngine:
    """Olayları simülasyon saatine göre motora verir, panoyu periyodik çizer."""
    if speed <= 0:
        raise ValueError("speed must be positive")
    if color is None:
        color = out.isatty() and "NO_COLOR" not in os.environ
    engine = DetectionEngine()
    if not events:
        return engine

    start, end = events[0].timestamp, events[-1].timestamp
    sim_now, i, n = start, 0, len(events)
    step = refresh_sec * speed  # her yenilemede simülasyon saati bu kadar ilerler

    while i < n:
        sim_now += step
        before = i
        while i < n and events[i].timestamp <= sim_now:
            engine.process(events[i])
            i += 1
        state = DemoState(
            sim_time=min(sim_now, end),
            start_time=start,
            end_time=end,
            processed=i,
            total=n,
            events_per_sec=(i - before) / step,
            engine=engine,
        )
        out.write(CLEAR + render(state, color=color) + "\n")
        out.flush()
        sleep(refresh_sec)
    return engine
