"""Command-line interface.

cyber-detector generate --events 10000          # generate data
cyber-detector detect   --input data/events.csv # scan the events in a file
cyber-detector evaluate --events 10000          # generate + scan + measure accuracy
cyber-detector demo     --speed 20              # live terminal dashboard
cyber-detector serve    --port 5001             # web interface
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from cyber_detector import generator
from cyber_detector.detect.alert import Alert
from cyber_detector.engine import DetectionEngine
from cyber_detector.evaluate import evaluate


def _fmt_alert(a: Alert) -> str:
    return f"[{a.severity}] {a.attack_type:<18} {a.src_ip:<16} -> {a.dst_ip:<11} {a.detail}"


def cmd_detect(args: argparse.Namespace) -> None:
    engine = DetectionEngine(profile=args.profile)
    stats = engine.run(generator.read_events(args.input))
    print(f"{stats.events:,} events | {stats.elapsed_sec:.2f} s | {stats.throughput:,.0f} events/s")
    print(f"\n{stats.alerts} alerts (by priority):")
    for alert in engine.ranked_alerts():
        print("  " + _fmt_alert(alert))
    print("\nTop talkers:")
    for ip, s in engine.top_talkers(args.top):
        print(f"  {ip:<16} {s.requests:>7,} requests  {s.fails:>5} failed")
    if args.profile:
        print("\nTime per detector:")
        for name, sec in sorted(stats.detector_time.items(), key=lambda kv: -kv[1]):
            print(f"  {name:<12} {sec * 1000:8.1f} ms")


def cmd_evaluate(args: argparse.Namespace) -> None:
    gen = generator.LogGenerator(seed=args.seed)
    events = gen.generate(args.events)
    engine = DetectionEngine()
    stats = engine.run(events)
    result = evaluate(engine.history, gen.truth)
    print(f"{stats.events:,} events | {stats.throughput:,.0f} events/s | seed={args.seed}\n")
    print(result.summary())


def cmd_demo(args: argparse.Namespace) -> None:
    from cyber_detector.demo import run_demo  # load only when the demo is requested

    gen = generator.LogGenerator(seed=args.seed)
    events = gen.generate(args.events)
    engine = run_demo(events, speed=args.speed)
    print("\nDemo finished. Accuracy:\n")
    print(evaluate(engine.history, gen.truth).summary())


def _prepare_credentials(announce: bool) -> None:
    """Makes sure both accounts have a password and shows generated ones once.

    Passwords normally come from CYBER_ADMIN_PASSWORD / CYBER_ANALYST_PASSWORD. If one is
    missing, a random one is generated and exported to the environment, so the debug
    reloader's child process (which inherits it) keeps the same password across reloads.
    """
    import secrets

    for role in ("ADMIN", "ANALYST"):
        name = f"CYBER_{role}_PASSWORD"
        if not os.environ.get(name):
            os.environ[name] = secrets.token_urlsafe(12)
            if announce:
                print(f"  {role.lower():<8} password: {os.environ[name]}   (generated, shown once)")


def cmd_serve(args: argparse.Namespace) -> None:
    try:
        from cyber_detector.web import create_app  # Flask is only needed for the web interface
    except ModuleNotFoundError as exc:
        if exc.name != "flask":
            raise
        msg = 'Flask is not installed. Run: python -m pip install -e ".[web]"'
        raise SystemExit(msg) from exc

    # Debug kipinde Flask kendini iki süreç olarak çalıştırır: değişiklikleri izleyen
    # üst süreç ve gerçekten hizmet veren alt süreç (WERKZEUG_RUN_MAIN=true).
    # Motoru yalnızca hizmet veren süreçte başlatıyoruz, üstte boşuna çalışmasın.
    serving = not args.debug or os.environ.get("WERKZEUG_RUN_MAIN") == "true"
    _prepare_credentials(announce=os.environ.get("WERKZEUG_RUN_MAIN") != "true")
    app = create_app({"DETECTION_AUTOSTART": serving})
    app.run(host=args.host, port=args.port, debug=args.debug)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="cyber-detector", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("generate", help="generate synthetic logs")
    p_gen.add_argument("--events", type=int, default=10_000)
    p_gen.add_argument("--seed", type=int, default=42)
    p_gen.add_argument("--out", type=Path, default=Path("data"))

    p_det = sub.add_parser("detect", help="scan a log file")
    p_det.add_argument("--input", type=Path, default=Path("data/events.csv"))
    p_det.add_argument("--top", type=int, default=10, help="number of top talkers to show")
    p_det.add_argument("--profile", action="store_true", help="measure time per detector")

    p_eval = sub.add_parser("evaluate", help="generate + scan + measure accuracy")
    p_eval.add_argument("--events", type=int, default=10_000)
    p_eval.add_argument("--seed", type=int, default=42)

    p_demo = sub.add_parser("demo", help="live terminal dashboard")
    p_demo.add_argument("--events", type=int, default=10_000)
    p_demo.add_argument("--seed", type=int, default=42)
    p_demo.add_argument("--speed", type=float, default=20.0, help="playback speed multiplier")

    p_srv = sub.add_parser("serve", help="start the web interface")
    p_srv.add_argument("--host", default="127.0.0.1", help="default: this computer only")
    p_srv.add_argument("--port", type=int, default=5001)
    p_srv.add_argument("--debug", action="store_true", help="development mode (auto-reload)")

    args = parser.parse_args(argv)
    if args.command == "generate":
        generator.main(
            ["--events", str(args.events), "--seed", str(args.seed), "--out", str(args.out)]
        )
    elif args.command == "detect":
        cmd_detect(args)
    elif args.command == "evaluate":
        cmd_evaluate(args)
    elif args.command == "demo":
        cmd_demo(args)
    elif args.command == "serve":
        cmd_serve(args)


if __name__ == "__main__":
    main()
