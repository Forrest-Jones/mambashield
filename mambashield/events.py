"""Score an offline event log (JSON Lines). Lets you replay EDR/Sysmon/proxy
exports, or the simulator's synthetic events, through the same scoring engine.

Event types (one JSON object per line):
  {"type":"process","pid":10,"name":"python.exe","exe":"...","cmdline":[...],
   "parent_name":"invoice.exe","parent_signed":false}
  {"type":"net","pid":10,"host":"api.openai.com"}
  {"type":"input","pid":10,"evidence":"SetWindowsHookEx WH_KEYBOARD_LL"}
  {"type":"exec","pid":10}            # runtime exec/eval of a fetched string
  {"type":"frozen","pid":10}          # PyInstaller/Nuitka packaged binary
"""
from __future__ import annotations

import json

from .scoring import ProcessFacts


def load_events(lines) -> list[ProcessFacts]:
    procs: dict[int, ProcessFacts] = {}

    def get(pid: int) -> ProcessFacts:
        return procs.setdefault(pid, ProcessFacts(pid=pid))

    for n, raw in enumerate(lines, 1):
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            continue
        try:
            ev = json.loads(raw)
        except json.JSONDecodeError as e:
            raise ValueError(f"line {n}: {e}") from None
        pid = int(ev.get("pid", 0))
        f = get(pid)
        t = ev.get("type")
        if t == "process":
            for k in ("name", "exe", "cmdline", "parent_name", "parent_exe", "parent_signed", "script_on_disk"):
                if k in ev:
                    setattr(f, k, ev[k])
        elif t == "net":
            if ev.get("host") and ev["host"] not in f.remote_hosts:
                f.remote_hosts.append(ev["host"])
        elif t == "input":
            f.input_monitoring = True
            if ev.get("evidence"):
                f.input_evidence.append(ev["evidence"])
        elif t == "exec":
            f.exec_from_memory_hint = True
        elif t == "frozen":
            f.frozen_python = True
    return list(procs.values())
