"""User-confirmed response. Nothing happens without an explicit typed choice."""
from __future__ import annotations

import json
import os
import time

import psutil

QUARANTINE_DIR = os.path.join(os.path.expanduser("~"), ".mambashield", "quarantine")


def write_report(verdict, facts, directory: str = QUARANTINE_DIR) -> str:
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, f"{int(time.time())}-pid{verdict.pid}.json")
    with open(path, "w") as fh:
        json.dump({"verdict": verdict.to_dict(), "facts": facts.to_dict()}, fh, indent=2)
    return path


def prompt_action(verdict, facts, ask=input, out=print) -> str:
    """Ask the user what to do. Returns 'suspend', 'kill' or 'ignore'.
    Default (empty/unknown answer) is always 'ignore'."""
    out(f"\n  PID {verdict.pid} {verdict.name!r} scored {verdict.score} ({verdict.level}).")
    out("  [s] suspend (freeze, reversible)  [k] kill  [i] ignore (default)")
    try:
        ans = (ask("  Your choice: ") or "").strip().lower()
    except EOFError:
        ans = ""
    if ans not in ("s", "k"):
        out("  Ignored. No action taken.")
        return "ignore"
    confirm_word = "SUSPEND" if ans == "s" else "KILL"
    try:
        c = (ask(f"  Type {confirm_word} to confirm: ") or "").strip()
    except EOFError:
        c = ""
    if c != confirm_word:
        out("  Not confirmed. No action taken.")
        return "ignore"
    report = write_report(verdict, facts)
    try:
        p = psutil.Process(verdict.pid)
        if ans == "s":
            p.suspend()
            out(f"  Suspended PID {verdict.pid}. Resume with: kill -CONT {verdict.pid} (or Resume in Task Manager / Process Explorer). Report: {report}")
            return "suspend"
        p.kill()
        out(f"  Killed PID {verdict.pid}. Report: {report}")
        return "kill"
    except psutil.Error as e:
        out(f"  Could not act on PID {verdict.pid}: {e}. Report saved: {report}")
        return "ignore"
