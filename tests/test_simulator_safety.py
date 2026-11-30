"""The lab simulator must stay harmless: localhost-only sockets, no input capture."""
import re

from mambashield.simulator import CHILD_CODE


def test_child_connects_only_to_localhost():
    targets = re.findall(r"create_connection\(\(\s*([^,]+),", CHILD_CODE)
    assert targets, "expected the simulator child to open its two stand-in sockets"
    assert all(t.strip() in ('"127.0.0.1"', "'127.0.0.1'") for t in targets)
    assert "urllib" not in CHILD_CODE and "requests" not in CHILD_CODE


def test_child_has_no_input_capture():
    banned = ["pynput", "SetWindowsHookEx", "GetAsyncKeyState", "/dev/input",
              "keyboard", "ctypes", "exec(", "eval(", "subprocess", "os.system"]
    for word in banned:
        assert word not in CHILD_CODE, word
