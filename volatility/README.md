# MambaShield for Volatility 3: `mambashield.MambaScan`

**Find AI-synthesized, in-memory malware (the "BlackMamba" pattern) in memory images, and explain every point of the score.**

Author: Forrest Jones · License: MIT · Tested with Volatility 3 Framework 2.28.2 (latest on PyPI, Nov 2026)

| Plugin | OS | What it scores |
|---|---|---|
| `mambashield.MambaScan` | Windows (x86/x64) | PEB command line, loaded DLLs, main-module IAT, private VAD strings |
| `mambashield.LinuxMambaScan` | Linux (x86/x64) | argv from `mm->arg_start`, file-backed and anonymous VMAs, open file descriptors |

## Why this plugin exists (research value)

In 2023 HYAS Labs published **BlackMamba**, a proof of concept that:

1. ships as a benign packaged Python executable,
2. asks an LLM API (OpenAI) at runtime to *write* keylogger code, which comes back different every run,
3. runs that code with `exec()`, so **the malicious code only ever exists in memory**, and
4. exfiltrates keystrokes to a **Microsoft Teams incoming webhook**, which looks like trusted traffic with no C2 server to block.

That design defeats the artifacts most triage relies on. There's no malicious file to hash, no stable YARA signature, and network logs show only "trusted SaaS" destinations. **Memory is the one place where all of the pieces are present at the same time.** The interpreter, its in-memory code, the LLM API and webhook endpoints it talks to, and its keyboard-capture capability all coexist in a single process's address space.

MambaScan turns that into an explainable triage score per process. It uses the same engine and weights as the MambaShield live endpoint agent (`mambashield/scoring.py`), so a host scores the same in live response and in post-mortem memory forensics.

* A single signal stays low. Lots of programs call OpenAI, and plenty of bots post to Slack.
* **Combinations** of signals get bonus points, and those combinations are the BlackMamba fingerprint:
  * LLM API + keyboard monitoring
  * LLM API + code that isn't on disk
  * keyboard monitoring + webhook
* Every point carries **evidence a human can verify**: the virtual address of the string hit, the fd path, the IAT import, or the argv flag. Each one is mapped to MITRE ATT&CK (T1102, T1567, T1056.001, T1059, T1620, T1027.002, T1204).

As LLM-generated payloads become common, signature engines lose ground. Memory-resident behavior is the durable detection surface, and this plugin is a reusable, testable starting point for it.

## Signals

| Signal | Windows evidence | Linux evidence | Pts |
|---|---|---|---|
| LLM API reference | `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, Azure OpenAI, Bedrock, Mistral, Groq, OpenRouter… in **private** VADs (ASCII + UTF-16LE) | same, in anonymous VMAs | 15 |
| Webhook exfil channel | `webhook.office.com` (Teams), `logic.azure.com` (Teams Workflows), `hooks.slack.com`, `discord.com/api/webhooks`, `api.telegram.org/bot`, `webhook.site` | same | 25 |
| Keyboard monitoring | IAT imports `SetWindowsHookExA/W`, `GetAsyncKeyState`, `GetKeyboardState`, `RegisterRawInputDevices`, `GetRawInputData`; strings `WH_KEYBOARD_LL`, `pynput`… in private memory | open fds on `/dev/input/*` or `/dev/uinput`; `pynput`, `XRecordCreateContext` in anonymous memory | 20 |
| Code not on disk | `python -c`, stdin, `node -e`, `pwsh -enc` in the PEB command line | same, from argv | 20 |
| Packaged Python | PyInstaller `_MEI*` DLL paths, or embedded `python3x.dll` in a non-python image | `_MEI` / `libpython3` mapped into a non-python binary | 10 |
| Untrusted parent | interpreter whose parent image is in a user-writable path | parent `exe_file` in `/tmp`, `/home`, `/dev/shm`… | 15 |
| User-writable image | `C:\Users\…`, `C:\ProgramData\…`, `Temp` | `/tmp`, `/home`, `/dev/shm` | 5 |
| **Combos** | LLM+keyboard **30**, LLM+in-memory code **20**, keyboard+webhook **30** | | |

Levels: `LOW` ≥1, `MEDIUM` ≥30, `HIGH` ≥55, `CRITICAL` ≥80, capped at 100.

### False-positive controls (all learned from real images, see below)

* **Deep string scans only where they matter.** By default, memory is string-scanned only for interpreters, packaged Python and user-path executables. Use `--scan-all` for everything, or `--pid` for specific processes.
* **No scanning of security products or the Windows compressed store.** Defender (`MsMpEng.exe` etc.) and `MemCompression` are skipped unless named with `--pid`. A `--scan-all` run of a clean Windows 10 image flagged both before this rule, because their memory holds signatures and other processes' pages.
* **Indicator lists aren't live use.** A process holding ≥8 *different* vendors' API hosts and keylogger API names is almost always a list (an EDR, a proxy allowlist, or MambaShield's own simulator parent). That gets reported as a `note` row and isn't scored. `--strict` turns this off.
* **Expected input holders.** `systemd-logind`, Xorg/Wayland compositors, IME daemons, `csrss.exe`, `ctfmon.exe` and similar processes legitimately hold `/dev/input` or keyboard APIs.

## Install & usage

```bash
pip install volatility3 pefile
git clone https://github.com/Forrest-Jones/mambashield && cd mambashield

# Windows image
vol -p volatility/plugins -f memory.raw mambashield.MambaScan
vol -p volatility/plugins -f memory.raw mambashield.MambaScan --scan-all          # deep-scan every process
vol -p volatility/plugins -f memory.raw mambashield.MambaScan --pid 4242          # deep-scan one process
vol -p volatility/plugins -f memory.raw mambashield.MambaScan --min-score 0       # list every process
vol -r json -p volatility/plugins -f memory.raw mambashield.MambaScan > mamba.json # for a SIEM / timeline

# Linux image
vol -p volatility/plugins -s <symbols_dir> -f memory.lime mambashield.LinuxMambaScan
```

The plugin imports the shared scoring engine from the repository (`mambashield/`). If MambaShield is pip-installed, that copy is used instead.

The output is a tree. Each process row carries its total score, and its child rows carry each rule, its points and the evidence. Pivot from the evidence with standard plugins: `windows.vadinfo --address`, `windows.dumpfiles`, `linux.proc.Maps`, `linux.lsof`.

## Sample output: lab image with the harmless simulator (abridged)

`mambalab-debian13-sim.raw` is an isolated Debian 13 VM (kernel 6.12.118, **no network interface**). It runs the MambaShield simulator, which copies only the *shape* of BlackMamba:

* a `python3 -c` process with sockets to **localhost** whose request headers name `api.openai.com` and `contoso.webhook.office.com`
* a marker file named `SIMULATED-input-device-*` that stands in for an input device

It contains no keylogger code and captures no input. A benign `python3 /opt/control_script.py` runs alongside it as a control.

```
$ vol -p volatility/plugins -s symbols -f mambalab-debian13-sim.raw mambashield.LinuxMambaScan
PID  PPID Process    Score Level    Rule                Points Detail
758  751  python3.13 100   CRITICAL                     0      /usr/bin/python3 -c import socket, sys, time llm_port, hook_port, ...
* 758 ... llm_api             15  Talks to LLM API (api.openai.com) ...  Evidence: 'api.openai.com' string @ 0x3a7f5402  [T1102 Web Service]
* 758 ... webhook_unexpected  25  Posts to a chat/webhook service (webhook.office.com) ...  Evidence: 'webhook.office.com' string @ 0x3a7f5494  [T1567]
* 758 ... input_monitoring    20  ... Evidence: SIMULATED lab marker fd 3 -> /tmp/SIMULATED-input-device-f04wyamp.txt  [T1056.001 Keylogging]
* 758 ... inline_code         20  Interpreter is running code passed inline (-c) ...  Evidence: argv uses -c  [T1059]
* 758 ... combo_llm_plus_input      30  COMBO: the same process fetches code/text from an LLM API AND monitors the keyboard.
* 758 ... combo_llm_plus_exec       20  COMBO: interpreter calls an LLM API and runs code that is not on disk ...
* 758 ... combo_input_plus_webhook  30  COMBO: input monitoring plus outbound webhook posts ...
```

With `--min-score 0`, the control script (PID 753) is `CLEAN 0`. The simulator's parent (PID 751, which holds MambaShield's own indicator lists) shows only the note "26 different LLM/webhook/keylogger indicator strings in memory: looks like an indicator list … Not scored". Full outputs are in [`evidence/`](evidence/).

## Test evidence

| Image | Source | Result | Time |
|---|---|---|---|
| `mambalab-debian13-sim.raw` (1 GiB, Linux 6.12) | captured on our box from the isolated lab VM (steps in [`lab/build-lab-image.sh`](lab/build-lab-image.sh)) | **exactly 1 CRITICAL of 15 user processes: the simulator child (100/100)**; control script 0; the other 14 CLEAN | 17 s |
| `win-10_19041-2025_03.dmp` (Windows 10 19041) | official Volatility 3 test corpus (`volatility3-test-data` v0.0.1) | default: 0 flagged except `OneDrive.exe` LOW 5 (runs from AppData); `--scan-all` over all 120 processes: same single LOW, no MEDIUM/HIGH/CRITICAL | 10 s / 27 s |
| `linux-sample-1.bin` | official Volatility 3 test corpus | `--scan-all`: all 94 user processes CLEAN, including Xorg and GNOME | 42 s |

Automated tests: `tests/test_volatility_plugin.py`. The unit tests run in CI. The image tests run when `MAMBASCAN_LINUX_IMAGE`, `MAMBASCAN_WIN_IMAGE` and `MAMBASCAN_SYMBOLS` are set:

```bash
MAMBASCAN_SYMBOLS=./symbols MAMBASCAN_WIN_IMAGE=win-10_19041-2025_03.dmp \
MAMBASCAN_LINUX_IMAGE=mambalab-debian13-sim.raw pytest -q tests/test_volatility_plugin.py   # 9 passed
```

**Downloads:** the lab image (`mambalab-debian13-sim.raw.xz`, 98 MB), its ISF symbol file and SHA-256 sums are attached to the GitHub release [`volatility-sample-v1`](https://github.com/Forrest-Jones/mambashield/releases/tag/volatility-sample-v1).

## Limitations (honest)

* **No Windows positive image yet.** The Windows path is validated for zero false positives on a real Windows 10 image, and its scoring logic is unit-tested. There isn't yet a captured Windows image running a BlackMamba-pattern simulator, so that's next.
* String evidence means the host or API name is *present in private memory*. It doesn't prove a connection happened. Pair it with `windows.netscan` / `linux.sockstat`, which only give IPs.
* Paged-out memory hides evidence. An IAT read can fail if the PE header is paged out, and the plugin skips it silently.
* An attacker who knows this plugin could pad memory with decoy indicators to trigger the indicator-list rule. `--strict` disables that rule for high-assurance triage.
* Python bytecode-level evidence of `exec()` (code objects compiled from `<string>`) is future work.

## Safety

Defensive memory forensics only. No malware, keylogger or exploit code is in this repository. The simulator talks only to localhost and never touches input devices. [`tests/test_simulator_safety.py`](../tests/test_simulator_safety.py) enforces that in CI.
