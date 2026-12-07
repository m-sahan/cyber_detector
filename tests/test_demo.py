import io

import pytest

from cyber_detector.demo import CLEAR, DemoState, render, run_demo
from cyber_detector.engine import DetectionEngine
from cyber_detector.evaluate import evaluate
from cyber_detector.generator import LogGenerator


def test_render_without_alerts_says_traffic_is_normal():
    state = DemoState(0.0, 0.0, 10.0, 0, 100, 0.0, DetectionEngine())
    text = render(state, color=False)
    assert "henüz alarm yok" in text
    assert "\033[" not in text  # renk kapalıyken ANSI kodu yok


def test_render_shows_alerts_and_progress():
    gen = LogGenerator(seed=42)
    events = gen.generate(2_000)
    engine = DetectionEngine()
    engine.run(events)
    state = DemoState(
        events[-1].timestamp,
        events[0].timestamp,
        events[-1].timestamp,
        len(events),
        len(events),
        0.0,
        engine,
    )
    text = render(state, color=False)
    assert "100%" in text
    assert "BRUTE_FORCE" in text and "PORT_SCAN" in text


def test_run_demo_processes_everything_without_real_sleep():
    gen = LogGenerator(seed=42)
    events = gen.generate(2_000)
    out = io.StringIO()
    sleeps: list[float] = []
    engine = run_demo(events, speed=100, refresh_sec=1.0, out=out, sleep=sleeps.append)

    assert engine.stats.events == len(events)
    assert evaluate(engine.history, gen.truth).recall == 1.0
    # 600 sn log, yenileme başına 100 sn simülasyon -> ~6-7 kare
    assert 6 <= len(sleeps) <= 8
    assert out.getvalue().count(CLEAR) == len(sleeps)


def test_run_demo_handles_empty_input_and_bad_speed():
    assert run_demo([], out=io.StringIO()).stats.events == 0
    with pytest.raises(ValueError):
        run_demo([], speed=0)
