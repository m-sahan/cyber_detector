"""Komut satırı arayüzü.

cyber-detector generate --events 10000          # veri üret
cyber-detector detect   --input data/events.csv # dosyadaki olayları tara
cyber-detector evaluate --events 10000          # üret + tara + doğruluğu ölç
cyber-detector demo     --speed 20              # canlı pano
cyber-detector serve    --port 5000             # web arayüzü
"""

from __future__ import annotations

import argparse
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
    print(f"{stats.events:,} olay | {stats.elapsed_sec:.2f} sn | {stats.throughput:,.0f} olay/sn")
    print(f"\n{stats.alerts} alarm (önceliğe göre):")
    for alert in engine.ranked_alerts():
        print("  " + _fmt_alert(alert))
    print("\nEn aktif IP'ler:")
    for ip, s in engine.top_talkers(args.top):
        print(f"  {ip:<16} {s.requests:>7,} istek  {s.fails:>5} başarısız")
    if args.profile:
        print("\nDedektör başına süre:")
        for name, sec in sorted(stats.detector_time.items(), key=lambda kv: -kv[1]):
            print(f"  {name:<12} {sec * 1000:8.1f} ms")


def cmd_evaluate(args: argparse.Namespace) -> None:
    gen = generator.LogGenerator(seed=args.seed)
    events = gen.generate(args.events)
    engine = DetectionEngine()
    stats = engine.run(events)
    result = evaluate(engine.history, gen.truth)
    print(f"{stats.events:,} olay | {stats.throughput:,.0f} olay/sn | seed={args.seed}\n")
    print(result.summary())


def cmd_demo(args: argparse.Namespace) -> None:
    from cyber_detector.demo import run_demo  # yalnızca demo istenince yükle

    gen = generator.LogGenerator(seed=args.seed)
    events = gen.generate(args.events)
    engine = run_demo(events, speed=args.speed)
    print("\nDemo bitti. Doğruluk:\n")
    print(evaluate(engine.history, gen.truth).summary())


def cmd_serve(args: argparse.Namespace) -> None:
    try:
        from cyber_detector.web import create_app  # Flask yalnızca web için gerekir
    except ModuleNotFoundError as exc:
        if exc.name != "flask":
            raise
        msg = 'Flask kurulu değil. Şunu çalıştır: python -m pip install -e ".[web]"'
        raise SystemExit(msg) from exc

    app = create_app()
    app.run(host=args.host, port=args.port, debug=args.debug)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="cyber-detector", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("generate", help="sentetik log üret")
    p_gen.add_argument("--events", type=int, default=10_000)
    p_gen.add_argument("--seed", type=int, default=42)
    p_gen.add_argument("--out", type=Path, default=Path("data"))

    p_det = sub.add_parser("detect", help="bir log dosyasını tara")
    p_det.add_argument("--input", type=Path, default=Path("data/events.csv"))
    p_det.add_argument("--top", type=int, default=10, help="gösterilecek en aktif IP sayısı")
    p_det.add_argument("--profile", action="store_true", help="dedektör sürelerini ölç")

    p_eval = sub.add_parser("evaluate", help="üret + tara + doğruluğu ölç")
    p_eval.add_argument("--events", type=int, default=10_000)
    p_eval.add_argument("--seed", type=int, default=42)

    p_demo = sub.add_parser("demo", help="canlı terminal panosu")
    p_demo.add_argument("--events", type=int, default=10_000)
    p_demo.add_argument("--seed", type=int, default=42)
    p_demo.add_argument("--speed", type=float, default=20.0, help="kaç kat hızlı oynatılsın")

    p_srv = sub.add_parser("serve", help="web arayüzünü başlat")
    p_srv.add_argument("--host", default="127.0.0.1", help="varsayılan: yalnızca bu bilgisayar")
    p_srv.add_argument("--port", type=int, default=5000)
    p_srv.add_argument("--debug", action="store_true", help="geliştirme kipi (otomatik yenileme)")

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
