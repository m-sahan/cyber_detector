import pytest

from cyber_detector.cli import main
from cyber_detector.detect.alert import Alert
from cyber_detector.engine import DetectionEngine
from cyber_detector.evaluate import evaluate
from cyber_detector.generator import AttackRecord, LogGenerator


@pytest.fixture(scope="module")
def run_10k():
    gen = LogGenerator(seed=42)
    events = gen.generate(10_000)
    engine = DetectionEngine(profile=True)
    stats = engine.run(events)
    return gen, engine, stats


# ----------------------------------------------------------------------- engine
def test_engine_catches_every_attack_without_false_alarms(run_10k):
    gen, engine, _ = run_10k
    result = evaluate(engine.history, gen.truth)
    assert result.recall == 1.0
    assert result.precision == 1.0


@pytest.mark.parametrize("seed", [1, 7, 123])
def test_engine_is_robust_across_seeds(seed):
    gen = LogGenerator(seed=seed)
    engine = DetectionEngine()
    engine.run(gen.generate(5_000))
    result = evaluate(engine.history, gen.truth)
    assert result.recall == 1.0
    assert result.false_positives == 0


def test_ranked_alerts_are_by_severity(run_10k):
    _, engine, _ = run_10k
    severities = [a.severity for a in engine.ranked_alerts()]
    assert severities == sorted(severities, reverse=True)


def test_stats_and_profiling(run_10k):
    _, engine, stats = run_10k
    assert stats.events == 10_761
    assert stats.throughput > 0
    assert set(stats.detector_time) == {d.name for d in engine.detectors}


def test_top_talkers(run_10k):
    _, engine, _ = run_10k
    top = engine.top_talkers(5)
    counts = [s.requests for _, s in top]
    assert len(top) == 5
    assert counts == sorted(counts, reverse=True)


def test_on_alert_callback_receives_every_alert():
    seen: list[Alert] = []
    engine = DetectionEngine()
    engine.run(LogGenerator(seed=42).generate(2_000), on_alert=seen.append)
    assert seen == engine.history


# --------------------------------------------------------------------- evaluate
def _alert(kind: str, src: str, ts: float, dst: str = "10.0.1.10") -> Alert:
    return Alert(kind, src, dst, ts, 5, "")


def test_evaluate_counts_tp_fn_fp():
    truth = [
        AttackRecord("BRUTE_FORCE", "1.1.1.1", "10.0.1.20", 100, 130),
        AttackRecord("PORT_SCAN", "2.2.2.2", "10.0.1.10", 200, 205),
    ]
    alerts = [
        _alert("BRUTE_FORCE", "1.1.1.1", 110),  # TP, gecikme 10 sn
        _alert("BRUTE_FORCE", "1.1.1.1", 125),  # aynı saldırının tekrarı: FP değil
        _alert("FLOOD", "9.9.9.9", 50),  # FP
    ]
    r = evaluate(alerts, truth)
    assert (r.true_positives, r.false_negatives, r.false_positives) == (1, 1, 1)
    assert r.precision == pytest.approx(0.5)
    assert r.recall == pytest.approx(0.5)
    assert r.mean_latency == pytest.approx(10.0)
    assert r.missed[0].attack_type == "PORT_SCAN"


def test_evaluate_ddos_matches_on_destination():
    truth = [AttackRecord("DDOS", "*", "10.0.1.10", 0, 3)]
    assert evaluate([_alert("DDOS", "*", 1, dst="10.0.1.10")], truth).recall == 1.0
    assert evaluate([_alert("DDOS", "*", 1, dst="10.0.1.99")], truth).recall == 0.0


def test_evaluate_rejects_alert_outside_time_window():
    truth = [AttackRecord("BRUTE_FORCE", "1.1.1.1", "x", 100, 130)]
    assert evaluate([_alert("BRUTE_FORCE", "1.1.1.1", 500)], truth).recall == 0.0


# -------------------------------------------------------------------------- cli
def test_cli_evaluate_runs(capsys):
    main(["evaluate", "--events", "2000"])
    out = capsys.readouterr().out
    assert "Recall" in out and "100.00%" in out


def test_cli_generate_then_detect(tmp_path, capsys):
    main(["generate", "--events", "2000", "--out", str(tmp_path)])
    main(["detect", "--input", str(tmp_path / "events.csv"), "--profile"])
    out = capsys.readouterr().out
    assert "BRUTE_FORCE" in out and "Time per detector" in out


def test_record_alert_updates_heap_history_and_counter():
    engine = DetectionEngine()
    alert = Alert(
        timestamp=10.0,
        attack_type="BRUTE_FORCE",
        src_ip="10.0.0.9",
        dst_ip="10.0.0.1",
        severity=3,
        detail="x",
    )
    engine.record_alert(alert)
    assert engine.history == [alert]
    assert engine.stats.alerts == 1
    assert engine.alerts.pop() == alert
