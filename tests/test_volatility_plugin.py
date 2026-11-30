"""Tests for the Volatility 3 plugin. Unit tests always run (when volatility3 is
installed). Image tests need real memory images, which are too large for CI:
set MAMBASCAN_WIN_IMAGE / MAMBASCAN_LINUX_IMAGE (and MAMBASCAN_SYMBOLS) to run them."""
import importlib.util
import json
import os
import pathlib
import subprocess
import sys

import pytest

pytest.importorskip("volatility3")
ROOT = pathlib.Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "volatility" / "plugins" / "mambashield.py"
spec = importlib.util.spec_from_file_location("mambashield_vol_plugin", PLUGIN)
plugin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plugin)


def test_needles_cover_llm_and_webhooks_in_both_encodings():
    n = plugin.build_needles(utf16=True)
    assert b"api.openai.com" in n and "api.openai.com".encode("utf-16-le") in n
    assert b"webhook.office.com" in n and b"SetWindowsHookEx" in n
    assert b"discord.com" not in n, "bare discord.com would flag every browser"


def test_classify_hits():
    assert plugin.classify_hit(b"api.openai.com") == ("host", "api.openai.com")
    assert plugin.classify_hit("webhook.office.com".encode("utf-16-le")) == ("host", "webhook.office.com")
    assert plugin.classify_hit(b"discord.com/api/webhooks") == ("host", "discord.com")
    assert plugin.classify_hit(b"GetAsyncKeyState") == ("keyboard", "GetAsyncKeyState")


def test_windows_cmdline_split_keeps_inline_flag():
    parts = plugin.split_cmdline('"C:\\Users\\pat\\AppData\\Local\\Temp\\_MEI1\\python.exe" -c "import x"')
    assert parts[1] == "-c"
    assert plugin.scoring.inline_code_flag("python.exe", parts) == "-c"


def test_memory_hits_drive_the_same_score_as_the_cli():
    f = plugin.new_facts(pid=757, ppid=750, name="python3", exe="/usr/bin/python3",
                         cmdline=["/usr/bin/python3", "-c", "..."], parent_name="python3")
    ev = {}
    plugin.apply_hits(f, [(0x1000, b"api.openai.com"), (0x2000, b"webhook.office.com"), (0x3000, b"pynput")], ev)
    rows = plugin.score_rows(f, ev, 1)
    assert rows[0][1][3] == 100 and rows[0][1][4] == "CRITICAL"
    rules = {r[1][5] for r in rows[1:]}
    assert {"llm_api", "webhook_unexpected", "input_monitoring", "inline_code",
            "combo_llm_plus_input", "combo_input_plus_webhook", "combo_llm_plus_exec"} <= rules
    assert "0x1000" in " ".join(r[1][7] for r in rows)


def test_windows_keylogger_imports_count_as_input_monitoring():
    assert {"SetWindowsHookExW", "GetAsyncKeyState"} <= plugin.KEYBOARD_IMPORTS


def test_security_products_not_string_scanned():
    assert "msmpeng.exe" in plugin.NO_STRING_SCAN and "memcompression" in plugin.NO_STRING_SCAN


def test_candidates():
    assert plugin.is_candidate(plugin.new_facts(name="python.exe"))
    assert plugin.is_candidate(plugin.new_facts(name="invoice.exe", exe="C:\\Users\\a\\Downloads\\invoice.exe"))
    assert not plugin.is_candidate(plugin.new_facts(name="svchost.exe", exe="C:\\Windows\\System32\\svchost.exe"))


def _vol(image, plugin_name, *args):
    vol = pathlib.Path(sys.executable).with_name("vol")
    sym = os.environ.get("MAMBASCAN_SYMBOLS")
    cmd = [str(vol), "-q", "-r", "json", "-p", str(PLUGIN.parent)] + (["-s", sym] if sym else []) + ["-f", image, plugin_name, *args]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
    return json.loads(r.stdout)


@pytest.mark.skipif(not os.environ.get("MAMBASCAN_LINUX_IMAGE"), reason="set MAMBASCAN_LINUX_IMAGE")
def test_linux_lab_image_flags_only_the_simulator():
    rows = _vol(os.environ["MAMBASCAN_LINUX_IMAGE"], "mambashield.LinuxMambaScan", "--min-score", "0")
    crit = [x for x in rows if x["Level"] == "CRITICAL"]
    assert len(crit) == 1 and "-c" in crit[0]["Detail"]
    control = [x for x in rows if "control_script.py" in x["Detail"]]
    assert control and control[0]["Score"] == 0


@pytest.mark.skipif(not os.environ.get("MAMBASCAN_WIN_IMAGE"), reason="set MAMBASCAN_WIN_IMAGE")
def test_clean_windows_image_has_no_high_findings():
    rows = _vol(os.environ["MAMBASCAN_WIN_IMAGE"], "mambashield.MambaScan", "--scan-all")
    assert not [x for x in rows if x["Level"] in ("HIGH", "CRITICAL")]
