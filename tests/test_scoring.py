from mambashield.scoring import ProcessFacts, score, inline_code_flag, WEIGHTS


def rules(v):
    return {f.rule for f in v.findings}


def test_clean_process_scores_zero():
    v = score(ProcessFacts(pid=1, name="bash", exe="/usr/bin/bash", cmdline=["bash"]))
    assert v.score == 0 and v.level == "clean"


def test_browser_talking_to_llm_and_webhooks_is_expected():
    v = score(ProcessFacts(name="chrome.exe", remote_hosts=["api.openai.com", "hooks.slack.com"]))
    assert v.score == 0


def test_python_script_calling_llm_is_only_low():
    v = score(ProcessFacts(name="python3", cmdline=["python3", "app.py"], script_on_disk=True,
                           remote_hosts=["api.openai.com"]))
    assert rules(v) == {"llm_api"} and v.level == "low"


def test_full_blackmamba_pattern_is_critical():
    v = score(ProcessFacts(name="python.exe", cmdline=["python.exe", "-c", "x"],
                           remote_hosts=["api.openai.com", "acme.webhook.office.com"],
                           input_monitoring=True, input_evidence=["hook"], exec_from_memory_hint=True))
    assert v.level == "critical" and v.score == 100
    assert {"combo_llm_plus_input", "combo_llm_plus_exec", "combo_input_plus_webhook"} <= rules(v)


def test_combo_requires_both_halves():
    only_input = score(ProcessFacts(name="python3", cmdline=["python3", "a.py"], input_monitoring=True))
    assert not any(r.startswith("combo") for r in rules(only_input))
    llm_input = score(ProcessFacts(name="python3", cmdline=["python3", "a.py"], input_monitoring=True,
                                   remote_hosts=["api.anthropic.com"]))
    assert "combo_llm_plus_input" in rules(llm_input)
    assert llm_input.score == WEIGHTS["llm_api"] + WEIGHTS["input_monitoring"] + WEIGHTS["combo_llm_plus_input"]


def test_subdomain_matching():
    v = score(ProcessFacts(name="updater", remote_hosts=["myco.openai.azure.com"]))
    assert "llm_api" in rules(v)
    v = score(ProcessFacts(name="updater", remote_hosts=["notopenai.com"]))
    assert v.score == 0


def test_webhook_from_unexpected_process():
    v = score(ProcessFacts(name="svchelper.exe", remote_hosts=["discord.com"]))
    assert rules(v) == {"webhook_unexpected"}


def test_inline_code_flags():
    assert inline_code_flag("python3", ["python3", "-c", "print(1)"]) == "-c"
    assert inline_code_flag("python3", ["python3", "-u", "-c", "1"]) == "-c"
    assert inline_code_flag("python3", ["python3", "script.py", "-c"]) is None
    assert inline_code_flag("python3", ["python3"]) == "<stdin>"
    assert inline_code_flag("node", ["node", "-e", "1"]) == "-e"
    assert inline_code_flag("powershell.exe", ["powershell.exe", "-EncodedCommand", "AAA"]) == "-EncodedCommand"
    assert inline_code_flag("bash", ["bash", "-c", "ls"]) is None


def test_deleted_script_counts_as_not_on_disk():
    v = score(ProcessFacts(name="python3", cmdline=["python3", "/tmp/gone.py"], script_on_disk=False))
    assert "inline_code" in rules(v)


def test_unsigned_parent_spawning_interpreter():
    v = score(ProcessFacts(name="python.exe", cmdline=["python.exe", "a.py"], script_on_disk=True,
                           parent_name="invoice.exe", parent_signed=False))
    assert "unsigned_parent_spawns_interpreter" in rules(v)
    v2 = score(ProcessFacts(name="python.exe", cmdline=["python.exe", "a.py"], script_on_disk=True,
                            parent_name="explorer.exe", parent_signed=True))
    assert v2.score == 0


def test_every_finding_is_explained():
    v = score(ProcessFacts(name="python.exe", cmdline=["python.exe", "-c", "x"], frozen_python=True,
                           remote_hosts=["api.openai.com"], exe="/tmp/x/python.exe"))
    assert all(f.reason and f.points > 0 for f in v.findings)
