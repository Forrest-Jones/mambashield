# 🛡️ MambaShield

**Behavior-based detection for AI-synthesized, in-memory malware (the "BlackMamba" pattern).**

[Live site + interactive demo](https://forrest-jones.github.io/mambashield/) · MIT · Python 3.9+ · Windows / Linux (CI-tested) · macOS (pure Python, not yet CI-tested: no macOS runners assigned)

![MambaShield](screenshots/cover.png)

## The threat in 30 seconds

In 2023, HYAS Labs published **BlackMamba**, a proof-of-concept keylogger that:

1. ships as a harmless-looking packaged Python executable,
2. **asks an LLM API (OpenAI) to write its keylogging code at runtime**, so the code is different every run (polymorphic),
3. runs that code **in memory with `exec()`**, so nothing malicious is ever written to disk,
4. exfiltrates keystrokes through a **Microsoft Teams incoming webhook**, which is trusted traffic with no C2 server to block.

Signature scanners have nothing stable to match. Every step looks normal on its own, but **the combination doesn't.**

## What MambaShield does

It scores each process on **behavioral signals** and explains every point:

| Signal | Points | MITRE |
|---|---|---|
| LLM API contact from a non-browser, non-IDE process | 15 | T1102 |
| Chat/webhook posts (Teams, Slack, Discord, Telegram…) from a non-client process | 25 | T1567 |
| Keyboard/input monitoring indicators | 20 | T1056.001 |
| Interpreter running code not on disk (`python -c`, stdin, `node -e`, `pwsh -enc`, deleted script) | 20 | T1059 |
| Telemetry saw `exec`/`eval` of a fetched string (via `analyze`) | 15 | T1620 |
| Packaged Python (PyInstaller `_MEI`, embedded libpython) | 10 | T1027.002 |
| Interpreter spawned by an unsigned / user-writable parent | 15 | T1204 |
| Runs from a user-writable path | 5 | |
| **COMBO** LLM API + keyboard monitoring | **30** | |
| **COMBO** LLM API + code not on disk | **20** | |
| **COMBO** keyboard monitoring + webhook | **30** | |

Levels: `low` ≥1 · `medium` ≥30 · `high` ≥55 · `critical` ≥80 (capped at 100). A single legit behavior, like your script that calls GPT, stays **low**. The full BlackMamba chain hits **100**.

## Install

```bash
pip install git+https://github.com/Forrest-Jones/mambashield
```

## Use

```bash
mambashield demo                       # harmless simulator + scan, in one step
mambashield scan                       # score running processes (exit code 2 if high/critical)
mambashield scan --watch 10            # continuous
mambashield scan --json > report.json  # SIEM-friendly
mambashield scan --respond             # offer suspend/kill (asks; you must type SUSPEND or KILL)
mambashield simulate                   # run the harmless simulator, then: mambashield scan --lab
mambashield simulate --events ev.jsonl # write a synthetic event log
mambashield analyze ev.jsonl           # score EDR / Sysmon / proxy exports (JSONL)
```

Run it as admin/root to see every user's processes.

![demo](screenshots/cli-demo.png)
![analyze](screenshots/cli-analyze.png)

### Event log format (`analyze`)

```json
{"type":"process","pid":10,"name":"python.exe","cmdline":["python.exe","-c","..."],"parent_name":"invoice.exe","parent_signed":false}
{"type":"net","pid":10,"host":"api.openai.com"}
{"type":"input","pid":10,"evidence":"SetWindowsHookEx WH_KEYBOARD_LL"}
{"type":"exec","pid":10}
{"type":"net","pid":10,"host":"contoso.webhook.office.com"}
```

Map your EDR's DNS, process-creation and hook events to this format to get the same explainable score.

## Memory forensics: Volatility 3 plugin

`volatility/plugins/mambashield.py` adds `mambashield.MambaScan` (Windows) and `mambashield.LinuxMambaScan` (Linux) to Volatility 3. They use the same scoring engine to find the BlackMamba pattern in memory images:

* an interpreter running code that isn't on disk
* LLM API hosts and webhook endpoints in private memory
* keyboard-hook imports or input-device handles

```bash
vol -p volatility/plugins -f memory.raw mambashield.MambaScan
```

See [volatility/README.md](volatility/README.md) for usage, sample output, test evidence and a downloadable lab memory image.

## Safe by design

* **No malware, no keylogger code, not even a "sample".** The simulator holds two localhost TCP sockets and a marker text file named `SIMULATED-input-device-*.txt`. It never reads input, and a test enforces that.
* **Read-only by default.** `--respond` only offers actions, and the default is *ignore*. Suspend/kill require a second typed confirmation, and an evidence report is saved to `~/.mambashield/quarantine/`.

## Hardening (the real antidote)

* **Egress allowlist** for LLM APIs and chat webhooks through a proxy ([`rules/egress/squid-allowlist.conf`](rules/egress/squid-allowlist.conf)).
* **Block Teams Incoming Webhooks** in the Teams admin center (Teams apps → Manage apps → *Incoming Webhook*, restrict *Workflows*). Allow `*.webhook.office.com` / `*.logic.azure.com` only from automation hosts.
* **Behavioral EDR rules**: [Sigma](rules/sigma/), [YARA-L 2.0](rules/yara-l/blackmamba_pattern.yaral), [Defender KQL](rules/kql/mde_blackmamba_hunt.kql).
* **Script visibility**: PowerShell Script Block Logging + AMSI; Python audit hooks (PEP 578) for `exec`/`compile`.
* **App control** (WDAC/AppLocker/Santa) for unsigned binaries in user-writable folders.
* **Scoped API keys** with spend limits.

## Screenshots

| Site | Demo | Hardening |
|---|---|---|
| ![](screenshots/site-hero.png) | ![](screenshots/site-demo-blackmamba.png) | ![](screenshots/site-hardening.png) |

## Limits (honest)

* Live mode matches network peers by resolved IP. Tenant-specific Teams webhook hosts (`<tenant>.webhook.office.com`) are best matched by DNS name, so feed DNS logs through `analyze`.
* Windows low-level keyboard hooks and macOS Input Monitoring grants aren't visible to an unprivileged Python process. Use EDR/OS telemetry with `analyze`.
* "Unsigned parent" in live mode means "parent runs from a user-writable path". Real code-signing status should come from your EDR.
* It's a behavioral layer that adds to your EDR, not a replacement for it.

## Develop

```bash
pip install -e . pytest && pytest -q
python site-src/build.py   # regenerate docs/index.html (inlines /rules)
```

## References

* HYAS Labs, *BlackMamba: Using AI to Generate Polymorphic Malware* (2023)
* Dark Reading, [AI-Powered 'BlackMamba' Keylogging Attack Evades Modern EDR Security](https://www.darkreading.com/endpoint-security/ai-blackmamba-keylogging-edr-security)
* CSO Online, [ChatGPT creates mutating malware that evades detection by EDR](https://www.csoonline.com/article/575487/chatgpt-creates-mutating-malware-that-evades-detection-by-edr.html)

MIT © 2026 Forrest Jones
