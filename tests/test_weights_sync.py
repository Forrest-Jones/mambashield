import json
import pathlib
import re

from mambashield.scoring import WEIGHTS, ProcessFacts, score

DEMO = pathlib.Path(__file__).resolve().parents[1] / "docs" / "demo.js"


def test_site_demo_uses_same_weights_as_engine():
    m = re.search(r"const WEIGHTS = (\{.*?\});", DEMO.read_text())
    assert m, "WEIGHTS not found in docs/demo.js"
    assert json.loads(m.group(1)) == WEIGHTS


def test_blackmamba_preset_matches_engine():
    # docs preset "blackmamba" == these facts in the engine
    v = score(ProcessFacts(name="python.exe", cmdline=["python.exe", "-c", "x"], frozen_python=True,
                           remote_hosts=["api.openai.com", "x.webhook.office.com"], input_monitoring=True,
                           exec_from_memory_hint=True, parent_name="invoice.exe", parent_signed=False))
    assert v.score == 100 and v.level == "critical"
