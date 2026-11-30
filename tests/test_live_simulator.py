import sys

import pytest

from mambashield.collector import collect_all, load_lab_map
from mambashield.scoring import score
from mambashield.simulator import Simulation, CHILD_CODE


def test_simulator_child_never_touches_input():
    banned = ["pynput", "keyboard", "evdev", "/dev/input", "ctypes", "GetAsyncKeyState",
              "SetWindowsHook", "Xlib", "clipboard", "pyautogui", "exec(", "eval("]
    for word in banned:
        assert word not in CHILD_CODE


@pytest.mark.skipif(sys.platform == "win32", reason="open_files on Windows needs admin for other users")
def test_live_scan_flags_simulator(tmp_path):
    with Simulation(seconds=20, lab_path=str(tmp_path / "lab.json")) as sim:
        lab = load_lab_map(sim.lab_path)
        facts = [f for f in collect_all({}, lab) if f.pid == sim.proc.pid]
        assert facts, "simulator process not found"
        v = score(facts[0])
        rules = {f.rule for f in v.findings}
        assert {"llm_api", "webhook_unexpected", "inline_code", "input_monitoring"} <= rules
        assert v.level == "critical"
    assert not (tmp_path / "lab.json").exists()
