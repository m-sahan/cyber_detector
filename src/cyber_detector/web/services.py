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

import bisect
import threading
from collections.abc import Sequence
from dataclasses import replace
from typing import Any

from cyber_detector.detect.alert import Alert
from cyber_detector.engine import DetectionEngine
from cyber_detector.event import Event


def alert_to_dict(alert_id: int, alert: Alert, wall_time: float | None = None) -> dict[str, Any]:
    """Turns an alert into a JSON-friendly dict. ``id`` is its sequence number in the stream.

    ``wall_time`` is set only for live alerts (raised by a real request, such as a
    brute-force attempt on the login form). Their ``timestamp`` is in replay log time so
    they sit correctly on the timeline, while ``wall_time`` is the real clock time."""
    return {
        "id": alert_id,
        "type": alert.attack_type,
        "src_ip": alert.src_ip,
        "dst_ip": alert.dst_ip,
        "timestamp": alert.timestamp,
        "severity": alert.severity,
        "detail": alert.detail,
        "live": wall_time is not None,
        "wall_time": wall_time,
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
        self._events = list(events)  # a copy: the simulator inserts into it
        events = self._events
        self._step = refresh_sec * speed  # the simulation clock advances this much per tick
        self._refresh = refresh_sec

        self._engine = DetectionEngine()
        self._lock = threading.Lock()
        self._next = 0  # index of the next unprocessed event
        self._start_time = events[0].timestamp if events else 0.0
        self._end_time = events[-1].timestamp if events else 0.0
        self._sim_now = self._start_time
        self._last_rate = 0.0  # events processed per real second in the last tick

        self._live: dict[int, float] = {}  # alert id -> real time, for live alerts only
        self._injected = 0  # events added by the attack simulator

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

    def record_live_alert(self, alert: Alert, wall_time: float) -> None:
        """Adds an alert raised outside the replay (for example by the login guard).

        It is re-stamped with the current replay time so it lands at the right spot on
        the timeline, and remembered as live so the interface can show its real time."""
        with self._lock:
            log_time = min(self._sim_now, self._end_time)
            self._engine.record_alert(replace(alert, timestamp=log_time))
            self._live[len(self._engine.history) - 1] = wall_time

    def inject(self, events: Sequence[Event]) -> int:
        """Slides events into the not-yet-processed part of the stream, in time order.

        The replay then handles them like any other event, so every detector sees a
        correctly ordered stream. Events dated in the past are moved to "now": the
        stream is already processed up to the clock and cannot be rewritten.
        Returns how many events were added."""
        if not events:
            return 0
        with self._lock:
            floor = self._sim_now
            for event in events:
                if event.timestamp < floor:
                    event = replace(event, timestamp=floor)
                bisect.insort(self._events, event, lo=self._next, key=lambda e: e.timestamp)
            self._end_time = max(self._end_time, self._events[-1].timestamp)
            self._injected += len(events)
            return len(events)

    @property
    def injected(self) -> int:
        with self._lock:
            return self._injected

    def clock(self) -> float:
        """The current replay time (log seconds since the epoch)."""
        with self._lock:
            return self._sim_now

    @property
    def step(self) -> float:
        """How much log time passes per tick."""
        return self._step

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
            return [
                alert_to_dict(i, history[i], self._live.get(i))
                for i in range(max(first, 0), len(history))
            ]
