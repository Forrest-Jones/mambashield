"""Live process collection with psutil. Read-only: never modifies a process.

Network connections give IP addresses, so watched domains are resolved
forward once at startup and matched by IP. A "lab map" (written by the
simulator) can tag local addresses as LLM/webhook endpoints for demos.
"""
from __future__ import annotations

import json
import os
import socket
from concurrent.futures import ThreadPoolExecutor

import psutil

from . import indicators as ind
from .scoring import ProcessFacts, is_interpreter, is_expected_client

TRUSTED_PREFIXES = ["/usr/", "/bin/", "/sbin/", "/lib/", "/opt/", "/snap/", "/system/",
                    "/applications/", "/library/", "c:\\windows\\", "c:\\program files"]


def _resolve(host: str) -> tuple[str, set[str]]:
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
        return host, {i[4][0] for i in infos}
    except OSError:
        return host, set()


def build_ip_map(extra_hosts=(), timeout_workers: int = 16) -> dict[str, str]:
    """Map IP -> watched hostname for every LLM API and webhook domain."""
    hosts = list(dict.fromkeys(list(ind.LLM_API_HOSTS) + list(ind.WEBHOOK_HOSTS) + list(extra_hosts)))
    ip_map: dict[str, str] = {}
    with ThreadPoolExecutor(timeout_workers) as ex:
        for host, ips in ex.map(_resolve, hosts):
            for ip in ips:
                ip_map.setdefault(ip, host)
    return ip_map


def load_lab_map(path: str | None) -> dict:
    if not path or not os.path.exists(path):
        return {}
    with open(path) as fh:
        return json.load(fh)


def _trusted_location(exe: str) -> bool | None:
    if not exe:
        return None
    e = exe.lower()
    if any(e.startswith(p) for p in TRUSTED_PREFIXES):
        return True
    if any(e.startswith(p) for p in ind.USER_WRITABLE_PREFIXES):
        return False
    return None


def _script_on_disk(p: psutil.Process, cmd: list[str]) -> bool | None:
    for arg in cmd[1:]:
        if arg.startswith("-"):
            if arg in ("-c", "-m", "-e"):
                return None   # handled by inline-code rule / module run
            continue
        path = arg if os.path.isabs(arg) else os.path.join(_safe(p.cwd, ""), arg)
        return os.path.exists(path)
    return None


def _safe(fn, default):
    try:
        return fn()
    except (psutil.Error, OSError):
        return default


def collect_one(p: psutil.Process, ip_map: dict[str, str], lab: dict) -> ProcessFacts | None:
    with p.oneshot():
        name = _safe(p.name, "")
        exe = _safe(p.exe, "")
        cmd = _safe(p.cmdline, []) or []
        conns = _safe(lambda: getattr(p, "net_connections", getattr(p, "connections", None))(kind="inet"), [])
    lab_hosts = lab.get("hosts", {})
    hosts = []
    for c in conns:
        if not c.raddr:
            continue
        ip, port = c.raddr.ip, c.raddr.port
        h = lab_hosts.get(f"{ip}:{port}") or ip_map.get(ip)
        if h:
            hosts.append(h)

    evidence: list[str] = []
    files = [f.path for f in _safe(p.open_files, [])]
    lab_inputs = set(lab.get("input_paths", []))
    for f in files:
        if f.startswith("/dev/input/") or f == "/dev/uinput":
            evidence.append(f"opened {f}")
        elif f in lab_inputs:
            evidence.append(f"SIMULATED input indicator {os.path.basename(f)}")
    frozen = False
    maps = _safe(p.memory_maps, []) if (is_interpreter(name) or hosts or evidence) else []
    for m in maps:
        path = (m.path or "").lower()
        if not is_expected_client(name) and any(h in path for h in ind.INPUT_MONITOR_MODULE_HINTS):
            evidence.append(f"loaded {os.path.basename(path)}")
        if any(h in path for h in ind.FROZEN_PYTHON_HINTS):
            frozen = True
        if not name.lower().startswith("python") and any(h in path for h in ind.EMBEDDED_PYTHON_HINTS):
            frozen = True

    parent = _safe(p.parent, None)
    pname = _safe(parent.name, "") if parent else ""
    pexe = _safe(parent.exe, "") if parent else ""
    return ProcessFacts(
        pid=p.pid, name=name, exe=exe, cmdline=cmd,
        parent_name=pname, parent_exe=pexe, parent_signed=_trusted_location(pexe),
        remote_hosts=sorted(set(hosts)),
        input_monitoring=bool(evidence), input_evidence=sorted(set(evidence)),
        frozen_python=frozen,
        script_on_disk=_script_on_disk(p, cmd) if is_interpreter(name) else None,
    )


def collect_all(ip_map: dict[str, str], lab: dict | None = None) -> list[ProcessFacts]:
    lab = lab or {}
    out = []
    for p in psutil.process_iter():
        if p.pid == os.getpid():
            continue
        facts = _safe(lambda: collect_one(p, ip_map, lab), None)
        if facts:
            out.append(facts)
    return out
