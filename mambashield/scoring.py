"""Explainable behavioral scoring. Pure functions: no I/O, fully testable.

A process is described by ProcessFacts (collected live by collector.py, parsed
from an event log by events.py, or built by hand in tests and the web demo).
Each rule that fires adds points and a plain-English reason. Some rules only
fire in combination, because the BlackMamba pattern is a *combination* of
individually ordinary behaviors.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict

from . import indicators as ind


@dataclass
class ProcessFacts:
    pid: int = 0
    name: str = ""
    exe: str = ""
    cmdline: list[str] = field(default_factory=list)
    parent_name: str = ""
    parent_exe: str = ""
    parent_signed: bool | None = None      # None = unknown on this platform
    remote_hosts: list[str] = field(default_factory=list)   # DNS names contacted
    input_monitoring: bool = False          # holds keyboard hook / input device / X RECORD
    input_evidence: list[str] = field(default_factory=list)
    frozen_python: bool = False             # PyInstaller/Nuitka style packaged Python
    script_on_disk: bool | None = None      # interpreter's script exists on disk
    exec_from_memory_hint: bool = False     # e.g. telemetry saw compile()/exec() of fetched text
    children: list[str] = field(default_factory=list)

    def to_dict(self):
        return asdict(self)


@dataclass
class Finding:
    rule: str
    points: int
    reason: str
    mitre: str = ""


@dataclass
class Verdict:
    pid: int
    name: str
    score: int
    level: str
    findings: list[Finding]

    def to_dict(self):
        return {
            "pid": self.pid, "name": self.name, "score": self.score, "level": self.level,
            "findings": [asdict(f) for f in self.findings],
        }


# Weights. Kept in one place so docs/demo.js can mirror them (see tests/test_weights_sync.py).
WEIGHTS = {
    "llm_api": 15,
    "webhook_unexpected": 25,
    "input_monitoring": 20,
    "inline_code": 20,
    "frozen_python": 10,
    "unsigned_parent_spawns_interpreter": 15,
    "user_writable_exe": 5,
    "exec_from_memory": 15,
    # combinations
    "combo_llm_plus_input": 30,
    "combo_llm_plus_exec": 20,
    "combo_input_plus_webhook": 30,
}

LEVELS = [(80, "critical"), (55, "high"), (30, "medium"), (1, "low"), (0, "clean")]


def _base(name: str) -> str:
    n = (name or "").lower().replace("\\", "/").rsplit("/", 1)[-1]
    for suffix in (".exe",):
        if n.endswith(suffix):
            n = n[: -len(suffix)]
    # python3.12 -> python, pythonw -> python
    if n.startswith("python"):
        return "python"
    return n


def is_interpreter(name: str) -> bool:
    n = (name or "").lower().replace("\\", "/").rsplit("/", 1)[-1]
    return n in ind.INTERPRETERS or _base(n) in {"python", "node", "ruby", "perl", "php", "pwsh", "powershell", "deno", "bun", "osascript"}


def is_expected_client(name: str) -> bool:
    n = (name or "").lower().replace("\\", "/").rsplit("/", 1)[-1]
    return n in ind.EXPECTED_CLIENTS or _base(n) in {x.replace(".exe", "") for x in ind.EXPECTED_CLIENTS}


def inline_code_flag(name: str, cmdline: list[str]) -> str | None:
    """Return the flag if the interpreter was told to run code from a string/stdin."""
    flags = ind.INLINE_CODE_FLAGS.get(_base(name))
    if not flags or not cmdline:
        return None
    for arg in cmdline[1:]:
        a = arg.lower()
        if a in flags:
            return arg
        if not a.startswith("-"):
            # first positional = script path; anything after belongs to the script
            return None
    # interpreter started with no script and no -c: reading code from stdin/pipe
    if _base(name) == "python" and all(a.startswith("-") for a in cmdline[1:]):
        return "<stdin>"
    return None


def score(f: ProcessFacts) -> Verdict:
    W = WEIGHTS
    out: list[Finding] = []

    llm = sorted({m for h in f.remote_hosts if (m := ind.host_matches(h, ind.LLM_API_HOSTS))})
    hooks = sorted({m for h in f.remote_hosts if (m := ind.host_matches(h, ind.WEBHOOK_HOSTS))})
    expected = is_expected_client(f.name)
    interp = is_interpreter(f.name) or f.frozen_python

    if llm and not expected:
        out.append(Finding("llm_api", W["llm_api"],
            f"Talks to LLM API ({', '.join(llm)}) from a non-chat, non-IDE process.", "T1102 Web Service"))
    if hooks and not expected:
        out.append(Finding("webhook_unexpected", W["webhook_unexpected"],
            f"Posts to a chat/webhook service ({', '.join(hooks)}) that is not the official client. "
            "BlackMamba exfiltrated keystrokes through a Microsoft Teams incoming webhook.",
            "T1567 Exfiltration Over Web Service"))
    if f.input_monitoring:
        ev = "; ".join(f.input_evidence[:3]) or "input-monitoring indicator"
        out.append(Finding("input_monitoring", W["input_monitoring"],
            f"Has keyboard/input monitoring capability ({ev}).", "T1056.001 Keylogging"))
    flag = inline_code_flag(f.name, f.cmdline)
    if flag:
        out.append(Finding("inline_code", W["inline_code"],
            f"Interpreter is running code passed inline ({flag}), not a script file on disk.",
            "T1059 Command and Scripting Interpreter"))
    elif interp and f.script_on_disk is False:
        out.append(Finding("inline_code", W["inline_code"],
            "Interpreter's script path no longer exists on disk (deleted or in-memory).",
            "T1059 Command and Scripting Interpreter"))
    if f.exec_from_memory_hint:
        out.append(Finding("exec_from_memory", W["exec_from_memory"],
            "Telemetry shows code compiled/executed from a runtime string (exec/eval of fetched text).",
            "T1620 Reflective Code Loading"))
    if f.frozen_python:
        out.append(Finding("frozen_python", W["frozen_python"],
            "Packaged ('compiled') Python executable, the same delivery form as the BlackMamba PoC.",
            "T1027.002 Software Packing"))
    if is_interpreter(f.name) and f.parent_signed is False and not is_interpreter(f.parent_name):
        out.append(Finding("unsigned_parent_spawns_interpreter", W["unsigned_parent_spawns_interpreter"],
            f"Spawned by an unsigned/unknown parent ({f.parent_name or f.parent_exe or '?'}).",
            "T1204 User Execution"))
    exe = (f.exe or "").lower()
    if exe and any(exe.startswith(p) for p in ind.USER_WRITABLE_PREFIXES) and not expected:
        out.append(Finding("user_writable_exe", W["user_writable_exe"],
            f"Runs from a user-writable location ({f.exe}).", ""))

    # --- combinations: the actual BlackMamba fingerprint ---
    fired = {x.rule for x in out}
    if "llm_api" in fired and "input_monitoring" in fired:
        out.append(Finding("combo_llm_plus_input", W["combo_llm_plus_input"],
            "COMBO: the same process fetches code/text from an LLM API AND monitors the keyboard.",
            "BlackMamba pattern"))
    if "llm_api" in fired and ("inline_code" in fired or "exec_from_memory" in fired) and interp:
        out.append(Finding("combo_llm_plus_exec", W["combo_llm_plus_exec"],
            "COMBO: interpreter calls an LLM API and runs code that is not on disk (possible exec() of generated code).",
            "BlackMamba pattern"))
    if "input_monitoring" in fired and "webhook_unexpected" in fired:
        out.append(Finding("combo_input_plus_webhook", W["combo_input_plus_webhook"],
            "COMBO: input monitoring plus outbound webhook posts, the classic capture-and-exfiltrate chain.",
            "BlackMamba pattern"))

    total = min(100, sum(x.points for x in out))
    level = next(lv for th, lv in LEVELS if total >= th)
    return Verdict(f.pid, f.name, total, level, out)
