"""mambashield command line."""
from __future__ import annotations

import argparse
import json
import sys
import time

from . import __version__
from .scoring import score, LEVELS

COLORS = {"critical": "\033[1;97;41m", "high": "\033[1;91m", "medium": "\033[1;93m",
          "low": "\033[36m", "clean": "\033[32m"}
RESET = "\033[0m"


def _c(level, text, color):
    return f"{COLORS[level]}{text}{RESET}" if color else text


def render(verdicts, color=True, min_score=1, out=print):
    shown = [v for v in verdicts if v.score >= min_score]
    shown.sort(key=lambda v: -v.score)
    if not shown:
        out(_c("clean", "No processes at or above the threshold. Nothing BlackMamba-shaped found.", color))
        return
    for v in shown:
        out(_c(v.level, f" {v.level.upper():8} {v.score:3}/100 ", color) + f"  PID {v.pid}  {v.name}")
        for f in v.findings:
            tag = f"  [{f.mitre}]" if f.mitre else ""
            out(f"     +{f.points:<3} {f.reason}{tag}")
        out("")


def _level_threshold(name: str) -> int:
    return dict((lv, th) for th, lv in LEVELS)[name]


def cmd_scan(a):
    from .collector import build_ip_map, collect_all, load_lab_map
    from .simulator import DEFAULT_LAB_PATH
    lab = load_lab_map(a.lab_map or (DEFAULT_LAB_PATH if a.lab else None))
    if a.lab and not lab:
        print("No simulator lab map found. Start one with: mambashield simulate", file=sys.stderr)
    ip_map = build_ip_map()
    while True:
        facts = collect_all(ip_map, lab)
        pairs = [(score(f), f) for f in facts]
        verdicts = [v for v, _ in pairs]
        if a.json:
            print(json.dumps([v.to_dict() for v in verdicts if v.score >= a.min_score], indent=2))
        else:
            print(f"MambaShield {__version__}  scanned {len(facts)} processes  {time.strftime('%Y-%m-%d %H:%M:%S %Z')}\n")
            render(verdicts, color=not a.no_color, min_score=a.min_score)
        if a.respond:
            from .respond import prompt_action
            th = _level_threshold(a.respond_level)
            for v, f in pairs:
                if v.score >= th:
                    prompt_action(v, f)
        worst = max((v.score for v in verdicts), default=0)
        if not a.watch:
            return 2 if worst >= _level_threshold("high") else 0
        time.sleep(a.watch)


def cmd_analyze(a):
    from .events import load_events
    with (sys.stdin if a.file == "-" else open(a.file)) as fh:
        facts = load_events(fh)
    verdicts = [score(f) for f in facts]
    if a.json:
        print(json.dumps([v.to_dict() for v in verdicts], indent=2))
    else:
        render(verdicts, color=not a.no_color, min_score=a.min_score)
    return 2 if max((v.score for v in verdicts), default=0) >= _level_threshold("high") else 0


def cmd_simulate(a):
    from .simulator import Simulation, synthetic_events
    if a.events:
        with open(a.events, "w") as fh:
            for e in synthetic_events():
                fh.write(json.dumps(e) + "\n")
        print(f"Wrote synthetic BlackMamba-pattern event log to {a.events}. Score it with: mambashield analyze {a.events}")
        return 0
    sim = Simulation(seconds=a.seconds)
    sim.start()
    print(f"Simulator running as PID {sim.proc.pid} for {a.seconds:.0f}s (harmless: localhost sockets + a marker file, no input capture).")
    print("In another terminal run:  mambashield scan --lab")
    try:
        sim.proc.wait()
    except KeyboardInterrupt:
        pass
    finally:
        sim.stop()
    return 0


def cmd_demo(a):
    """Start the simulator, scan once, show the result, clean up."""
    from .collector import build_ip_map, collect_all, load_lab_map
    from .simulator import Simulation
    with Simulation(seconds=30) as sim:
        lab = load_lab_map(sim.lab_path)
        facts = [f for f in collect_all(build_ip_map(), lab) if f.pid == sim.proc.pid]
        print(f"Demo: harmless simulator PID {sim.proc.pid}; scanning it the same way a live scan does.\n")
        render([score(f) for f in facts], color=not a.no_color)
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="mambashield",
        description="Behavior-based detector for LLM-synthesized in-memory malware (BlackMamba pattern).")
    p.add_argument("--version", action="version", version=f"mambashield {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="score running processes")
    s.add_argument("--watch", type=float, metavar="SECONDS", help="rescan every N seconds")
    s.add_argument("--min-score", type=int, default=1)
    s.add_argument("--json", action="store_true")
    s.add_argument("--no-color", action="store_true")
    s.add_argument("--respond", action="store_true", help="offer suspend/kill for flagged processes (asks you every time)")
    s.add_argument("--respond-level", default="high", choices=["medium", "high", "critical"])
    s.add_argument("--lab", action="store_true", help="also load the simulator's lab map")
    s.add_argument("--lab-map", help="path to a lab map JSON")
    s.set_defaults(fn=cmd_scan)

    an = sub.add_parser("analyze", help="score a JSONL event log (EDR/Sysmon export or simulator output)")
    an.add_argument("file", help="path or - for stdin")
    an.add_argument("--json", action="store_true")
    an.add_argument("--no-color", action="store_true")
    an.add_argument("--min-score", type=int, default=0)
    an.set_defaults(fn=cmd_analyze)

    sm = sub.add_parser("simulate", help="run the harmless pattern simulator")
    sm.add_argument("--seconds", type=float, default=120)
    sm.add_argument("--events", metavar="FILE", help="write a synthetic event log instead of running live")
    sm.set_defaults(fn=cmd_simulate)

    d = sub.add_parser("demo", help="simulate + scan in one step")
    d.add_argument("--no-color", action="store_true")
    d.set_defaults(fn=cmd_demo)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
