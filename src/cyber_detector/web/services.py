"""Service layer: the single gateway between the web and the engine.

Why a separate layer?
    * The engine (``DetectionEngine``) was written for one thread. If two threads call
      ``process`` at once, the detectors' internal state gets corrupted.
    * Web requests arrive on separate threads. If routes touched the engine directly,
      each one would have to solve locking on its own.

    The fix: only this class runs the engine. The outside world gets two lock-protected
    methods, ``snapshot`` and ``alerts_since``, and routes call only those.

Time model (same idea as demo.py):
    The log is replayed against a simulation clock. ``tick()`` advances the clock one
    step and feeds the engine the events whose time has come. The loop runs in a
    thread, but ``tick()`` can also be called on its own, so tests run
    deterministically with no sleeping and no waiting.
"""

from __future__ import annotations

import threading
from collections.abc import Sequence
from typing import Any

from cyber_detector.detect.alert import Alert
from cyber_detector.engine import DetectionEngine
from cyber_detector.event import Event


def alert_to_dict(alert_id: int, alert: Alert) -> dict[str, Any]:
    """Turns an alert into a JSON-friendly dict. ``id`` is its sequence number in the stream."""
    return {
        "id": alert_id,
        "type": alert.attack_type,
        "src_ip": alert.src_ip,
        "dst_ip": alert.dst_ip,
        "timestamp": alert.timestamp,
        "severity": alert.severity,
        "detail": alert.detail,
    }


class DetectionService:
    def __init__(
        self,
        events: Sequence[Event],
        speed: float = 20.0,
        refresh_sec: float = 0.25,
    ) -> None:
        if speed <= 0:
            raise ValueError("speed must be positive")
        if refresh_sec <= 0:
            raise ValueError("refresh_sec must be positive")
        self._events = events
        self._step = refresh_sec * speed  # the simulation clock advances this much per tick
        self._refresh = refresh_sec

        self._engine = DetectionEngine()
        self._lock = threading.Lock()
        self._next = 0  # index of the next unprocessed event
        self._start_time = events[0].timestamp if events else 0.0
        self._end_time = events[-1].timestamp if events else 0.0
        self._sim_now = self._start_time
        self._last_rate = 0.0  # events processed per real second in the last tick

        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    # ------------------------------------------------------------------ running
    def tick(self) -> int:
        """Advances the clock one step and processes due events. Returns how many were processed."""
        with self._lock:
            self._sim_now += self._step
            before = self._next
            while self._next < len(self._events) and self._events[self._next].timestamp <= (
                self._sim_now
            ):
                self._engine.process(self._events[self._next])
                self._next += 1
            processed = self._next - before
            self._last_rate = processed / self._refresh
            return processed

    def start(self) -> None:
        """Starts the background thread. Does nothing if it is already running."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="detection", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Stops the thread and waits for it to finish. Safe to call again."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def _loop(self) -> None:
        # Event.wait both sleeps and wakes immediately when stop() is called;
        # with time.sleep, shutdown could wait up to one full tick.
        while not self._stop.wait(self._refresh):
            self.tick()

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    # ------------------------------------------------------------------ reading
    def snapshot(self, top: int = 10) -> dict[str, Any]:
        """A consistent copy of the current state, taken under the lock."""
        with self._lock:
            eng = self._engine
            by_type: dict[str, int] = {}
            for alert in eng.history:
                by_type[alert.attack_type] = by_type.get(alert.attack_type, 0) + 1
            alerted = {a.src_ip for a in eng.history}
            talkers = [
                {
                    "ip": ip,
                    "requests": s.requests,
                    "fails": s.fails,
                    "alerted": ip in alerted,
                }
                for ip, s in eng.top_talkers(top)
            ]
            return {
                "running": self.running,
                "finished": self._next >= len(self._events),
                "sim_time": min(self._sim_now, self._end_time),
                "start_time": self._start_time,
                "end_time": self._end_time,
                "processed": self._next,
                "total": len(self._events),
                "events_per_sec": self._last_rate,
                "speed": self._step / self._refresh,  # simulated seconds per real second
                "alert_count": len(eng.history),
                "alerts_by_type": by_type,
                "top_talkers": talkers,
            }

    def alerts_since(self, after_id: int = -1) -> list[dict[str, Any]]:
        """Alerts numbered after ``after_id``. For live feeds: the client sends the last
        id it saw and receives only the new ones."""
        with self._lock:
            history = self._engine.history
            first = after_id + 1
            return [alert_to_dict(i, history[i]) for i in range(max(first, 0), len(history))]
