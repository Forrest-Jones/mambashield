"""Harmless BlackMamba-*pattern* simulator for demos and tests.

It reproduces only the observable *shape* of the attack so a detector can be
exercised safely:
  * a Python interpreter running inline code (python -c, nothing on disk)
  * a TCP connection to a local stand-in for an LLM API
  * a TCP connection to a local stand-in for a Teams webhook
  * an open file named SIMULATED-input-device (a plain temp text file)

It does NOT read the keyboard, mouse, clipboard or screen, does not contact
any real LLM or webhook, and sends only a fixed text string to localhost.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

DEFAULT_LAB_PATH = os.path.join(tempfile.gettempdir(), "mambashield-lab.json")

# The child program. Read it: it only opens sockets to 127.0.0.1, holds a
# temp file open, and sends a constant string. The Host headers name an LLM API
# and a Teams webhook so memory forensics (volatility/mambascan) has the same
# strings a real sample would leave, but the bytes only ever go to localhost.
# No input capture of any kind.
CHILD_CODE = r'''
import socket, sys, time
llm_port, hook_port, marker, seconds = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], float(sys.argv[4])
fh = open(marker, "r")                      # stands in for an input-monitoring handle
a = socket.create_connection(("127.0.0.1", llm_port))
b = socket.create_connection(("127.0.0.1", hook_port))
a.sendall(b"POST /v1/simulated HTTP/1.1\r\nHost: api.openai.com\r\nX-Lab: MambaShield-simulator\r\nContent-Length: 4\r\n\r\nping")
b.sendall(b"POST /webhookb2/simulated HTTP/1.1\r\nHost: contoso.webhook.office.com\r\nX-Lab: MambaShield-simulator\r\nContent-Length: 39\r\n\r\nMambaShield simulator: no data captured")
time.sleep(seconds)
'''


def _sink_server() -> tuple[socket.socket, int]:
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=lambda s=c: (s.recv(4096), time.sleep(3600)), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv, srv.getsockname()[1]


class Simulation:
    def __init__(self, seconds: float = 60, lab_path: str = DEFAULT_LAB_PATH):
        self.seconds = seconds
        self.lab_path = lab_path
        self.proc: subprocess.Popen | None = None
        self._servers = []
        self.marker = None

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    def start(self):
        llm_srv, llm_port = _sink_server()
        hook_srv, hook_port = _sink_server()
        self._servers = [llm_srv, hook_srv]
        fd, self.marker = tempfile.mkstemp(prefix="SIMULATED-input-device-", suffix=".txt")
        os.write(fd, b"MambaShield simulator marker file. Not an input device.\n")
        os.close(fd)
        lab = {
            "note": "MambaShield simulator lab map: local ports tagged as watched hosts",
            "hosts": {f"127.0.0.1:{llm_port}": "api.openai.com",
                      f"127.0.0.1:{hook_port}": "contoso.webhook.office.com"},
            "input_paths": [self.marker],
        }
        with open(self.lab_path, "w") as fh:
            json.dump(lab, fh, indent=2)
        self.proc = subprocess.Popen(
            [sys.executable, "-c", CHILD_CODE, str(llm_port), str(hook_port), self.marker, str(self.seconds)])
        time.sleep(0.8)  # let connections establish
        return self

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        for s in self._servers:
            s.close()
        for p in (self.marker, self.lab_path):
            if p and os.path.exists(p):
                os.remove(p)


def synthetic_events() -> list[dict]:
    """A synthetic event log describing the BlackMamba pattern plus benign noise."""
    return [
        {"type": "process", "pid": 4242, "name": "python.exe", "exe": "C:\\Users\\pat\\AppData\\Local\\Temp\\_MEI4242\\python.exe",
         "cmdline": ["python.exe", "-c", "<in-memory>"], "parent_name": "invoice_viewer.exe", "parent_signed": False},
        {"type": "frozen", "pid": 4242},
        {"type": "net", "pid": 4242, "host": "api.openai.com"},
        {"type": "exec", "pid": 4242},
        {"type": "input", "pid": 4242, "evidence": "SIMULATED: SetWindowsHookEx(WH_KEYBOARD_LL)"},
        {"type": "net", "pid": 4242, "host": "contoso.webhook.office.com"},
        {"type": "process", "pid": 100, "name": "Teams.exe", "exe": "C:\\Program Files\\WindowsApps\\MSTeams\\ms-teams.exe",
         "cmdline": ["ms-teams.exe"], "parent_name": "explorer.exe", "parent_signed": True},
        {"type": "net", "pid": 100, "host": "teams.microsoft.com"},
        {"type": "process", "pid": 200, "name": "python3", "exe": "/usr/bin/python3",
         "cmdline": ["python3", "/home/pat/notebooks/summarize.py"], "parent_name": "bash", "parent_signed": True,
         "script_on_disk": True},
        {"type": "net", "pid": 200, "host": "api.openai.com"},
        {"type": "process", "pid": 300, "name": "chrome.exe", "exe": "C:\\Program Files\\Google\\Chrome\\chrome.exe",
         "cmdline": ["chrome.exe"], "parent_name": "explorer.exe", "parent_signed": True},
        {"type": "net", "pid": 300, "host": "api.openai.com"},
        {"type": "net", "pid": 300, "host": "hooks.slack.com"},
    ]
