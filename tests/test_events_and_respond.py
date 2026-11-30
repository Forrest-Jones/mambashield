import io
import json
import subprocess
import sys

import psutil
import pytest

from mambashield.events import load_events
from mambashield.scoring import score
from mambashield.simulator import synthetic_events
from mambashield import respond


def test_synthetic_log_ranks_attack_first_and_benign_low():
    lines = [json.dumps(e) for e in synthetic_events()]
    verdicts = {v.pid: v for v in (score(f) for f in load_events(lines))}
    assert verdicts[4242].level == "critical"
    assert verdicts[100].score == 0     # Teams client
    assert verdicts[300].score == 0     # browser
    assert verdicts[200].level == "low"  # legit LLM script


def test_bad_json_reports_line():
    with pytest.raises(ValueError, match="line 2"):
        load_events(['{"type":"net","pid":1,"host":"x"}', "{nope"])


@pytest.fixture
def sleeper():
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    yield p
    p.kill()
    p.wait()


def _verdict_for(pid):
    from mambashield.scoring import ProcessFacts
    f = ProcessFacts(pid=pid, name="python3", cmdline=["python3", "-c", "x"])
    return score(f), f


@pytest.mark.parametrize("answers", [[""], ["i"], ["x"], ["k", "kill"], ["k", ""], ["s", "suspend"]])
def test_no_action_without_exact_confirmation(sleeper, answers, tmp_path, monkeypatch):
    monkeypatch.setattr(respond, "QUARANTINE_DIR", str(tmp_path))
    it = iter(answers)
    v, f = _verdict_for(sleeper.pid)
    result = respond.prompt_action(v, f, ask=lambda _: next(it), out=lambda *_: None)
    assert result == "ignore"
    assert psutil.Process(sleeper.pid).status() != psutil.STATUS_STOPPED
    assert sleeper.poll() is None


def test_eof_means_ignore(sleeper):
    def eof(_):
        raise EOFError
    v, f = _verdict_for(sleeper.pid)
    assert respond.prompt_action(v, f, ask=eof, out=lambda *_: None) == "ignore"
    assert sleeper.poll() is None


def test_confirmed_kill_works_and_writes_report(sleeper, tmp_path, monkeypatch):
    monkeypatch.setattr(respond, "QUARANTINE_DIR", str(tmp_path))
    monkeypatch.setattr(respond.write_report, "__defaults__", (str(tmp_path),))
    it = iter(["k", "KILL"])
    v, f = _verdict_for(sleeper.pid)
    assert respond.prompt_action(v, f, ask=lambda _: next(it), out=lambda *_: None) == "kill"
    sleeper.wait(5)
    assert list(tmp_path.glob("*.json"))
