# MambaShield for Volatility 3: find the BlackMamba pattern in memory images.
# Copyright (c) 2026 Forrest Jones. MIT License.
#
# Defensive memory forensics only. This plugin reads a memory image; it contains
# no malware, keylogger or exploit code.
"""Volatility 3 plugins that score processes for the "BlackMamba" pattern:
LLM-synthesized code executed in memory, keyboard monitoring, and exfiltration
through a chat webhook (Microsoft Teams, Slack, Discord, Telegram).

    vol -p volatility/plugins -f win.raw  mambashield.MambaScan
    vol -p volatility/plugins -f lin.lime mambashield.LinuxMambaScan

Scoring is shared with the MambaShield live CLI (mambashield/scoring.py), so a
process scores the same whether it is seen live or in a memory image.
"""
import importlib
import logging
import os
import shlex
import sys
from typing import Dict, Iterable, List, Optional, Set, Tuple

from volatility3.framework import constants, exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import scanners
from volatility3.framework.renderers import format_hints

vollog = logging.getLogger(__name__)


def _load_mambashield():
    """Import the shared scoring engine: installed package first, else the repo copy."""
    try:
        return importlib.import_module("mambashield.scoring"), importlib.import_module("mambashield.indicators")
    except ImportError:
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        if os.path.isdir(os.path.join(repo_root, "mambashield")) and repo_root not in sys.path:
            sys.path.insert(0, repo_root)
        return importlib.import_module("mambashield.scoring"), importlib.import_module("mambashield.indicators")


scoring, indicators = _load_mambashield()

# --- what we look for in process memory -------------------------------------

# needle -> canonical host used by the scoring engine
HOST_NEEDLES: Dict[bytes, str] = {}
for _h in indicators.LLM_API_HOSTS:
    HOST_NEEDLES[_h.encode()] = _h
# Webhook needles are specific paths/hosts so ordinary browsing does not match.
for _needle, _host in {
    "webhook.office.com": "webhook.office.com",
    "outlook.office.com/webhook": "outlook.office.com",
    "logic.azure.com": "logic.azure.com",
    "hooks.slack.com": "hooks.slack.com",
    "discord.com/api/webhooks": "discord.com",
    "discordapp.com/api/webhooks": "discordapp.com",
    "api.telegram.org/bot": "api.telegram.org",
    "webhook.site": "webhook.site",
}.items():
    HOST_NEEDLES[_needle.encode()] = _host

KEYBOARD_NEEDLES: List[bytes] = [
    b"SetWindowsHookEx", b"GetAsyncKeyState", b"GetKeyboardState", b"WH_KEYBOARD_LL",
    b"pynput", b"keyboard.on_press", b"/dev/input/event", b"XRecordCreateContext",
]
KEYBOARD_IMPORTS: Set[str] = {
    "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyboardState",
    "RegisterRawInputDevices", "GetRawInputData",
}
# Lab marker written by the harmless MambaShield simulator (stands in for an input device).
SIMULATOR_INPUT_MARKER = "SIMULATED-input-device"

# Processes whose memory legitimately holds detection strings for *other* programs:
# security products (signature databases) and the Windows compressed page store.
# They are still listed, but their memory is only string-scanned when named with --pid.
NO_STRING_SCAN = {
    "memcompression", "registry", "system", "msmpeng.exe", "nissrv.exe", "mpcmdrun.exe",
    "mpdefendercoreservice.exe", "securityhealthservice.exe", "csfalconservice.exe",
    "sentinelagent.exe", "mbamservice.exe", "avp.exe", "savservice.exe", "cylancesvc.exe",
    "elastic-endpoint.exe", "sysmon.exe", "sysmon64.exe", "falcon-sensor", "clamd", "freshclam",
}

# Programs that legitimately hold /dev/input/* open (session, display and power daemons).
EXPECTED_INPUT_HOLDERS = {
    "systemd-logind", "xorg", "xwayland", "gnome-shell", "kwin_wayland", "kwin_x11", "sway",
    "weston", "mutter", "acpid", "thermald", "gpm", "libinput", "upowerd", "triggerhappy", "thd",
    "gnome-settings-daemon", "gsd-media-keys", "gsd-keyboard", "ibus-daemon", "ibus-x11", "fcitx", "fcitx5",
    # Windows input stack
    "csrss.exe", "ctfmon.exe", "textinputhost.exe", "tabtip.exe", "osk.exe",
}

# A real BlackMamba-style process references one LLM API and one webhook. A process
# holding many *different* vendors' hosts and keylogger API names at once is almost
# always a list of indicators (a security tool, a proxy allowlist, this plugin's own
# simulator parent). Those string hits are reported as a note instead of scored.
# Use --strict to score them anyway.
INDICATOR_LIST_THRESHOLD = 8

MAX_REGION = 64 * 1024 * 1024
MAX_PER_PROCESS = 512 * 1024 * 1024


def build_needles(utf16: bool) -> List[bytes]:
    out = list(HOST_NEEDLES) + KEYBOARD_NEEDLES
    if utf16:
        out += [n.decode().encode("utf-16-le") for n in list(HOST_NEEDLES) + KEYBOARD_NEEDLES]
    return out


def classify_hit(raw: bytes) -> Tuple[str, str]:
    """Return ('host', host) or ('keyboard', needle) for a scanner hit."""
    try:
        text = raw.decode("utf-16-le") if b"\x00" in raw else raw.decode()
    except UnicodeDecodeError:
        text = raw.decode(errors="replace")
    key = text.encode()
    if key in HOST_NEEDLES:
        return "host", HOST_NEEDLES[key]
    return "keyboard", text


def split_cmdline(cmd: str) -> List[str]:
    if not cmd:
        return []
    try:
        return shlex.split(cmd, posix=False)
    except ValueError:
        return cmd.split()


def is_candidate(facts) -> bool:
    """Processes worth a deep (memory string) scan by default."""
    exe = (facts.exe or "").lower()
    return (
        scoring.is_interpreter(facts.name)
        or facts.frozen_python
        or any(exe.startswith(p) for p in indicators.USER_WRITABLE_PREFIXES)
    )


def trusted_location(path: str) -> Optional[bool]:
    p = (path or "").lower()
    if not p:
        return None
    if any(p.startswith(x) for x in ("c:\\windows\\", "c:\\program files", "\\systemroot\\", "/usr/", "/bin/", "/sbin/", "/lib/", "/opt/", "/snap/")):
        return True
    if any(p.startswith(x) for x in indicators.USER_WRITABLE_PREFIXES):
        return False
    return None


def score_rows(facts, evidence: Dict[str, List[str]], min_score: int):
    """Score facts and turn the verdict into TreeGrid rows (process row + one row per finding)."""
    v = scoring.score(facts)
    notes = evidence.get("_notes", [])
    if v.score < min_score and not (notes and min_score <= 0):
        return []
    rows = [(0, (facts.pid, facts.ppid, facts.name, v.score, v.level.upper(), "", 0,
                 " ".join((" ".join(facts.cmdline) or facts.exe or "").split())[:200]))]
    for f in v.findings:
        ev = "; ".join(evidence.get(f.rule, [])[:4])
        reason = f.reason + (f"  Evidence: {ev}" if ev else "") + (f"  [{f.mitre}]" if f.mitre else "")
        rows.append((1, (facts.pid, facts.ppid, facts.name, v.score, v.level.upper(), f.rule, f.points, reason)))
    for note in notes:
        rows.append((1, (facts.pid, facts.ppid, facts.name, v.score, v.level.upper(), "note", 0, note)))
    return rows


COLUMNS = [("PID", int), ("PPID", int), ("Process", str), ("Score", int), ("Level", str),
           ("Rule", str), ("Points", int), ("Detail", str)]




def new_facts(**kw):
    f = scoring.ProcessFacts(**{k: v for k, v in kw.items() if k != "ppid"})
    f.ppid = kw.get("ppid", 0)
    return f


def distinct_needles(hits: Iterable[Tuple[int, bytes]]) -> Set[str]:
    return {classify_hit(raw)[1] if classify_hit(raw)[0] == "keyboard" else "host:" + classify_hit(raw)[1] for _, raw in hits}


def looks_like_indicator_list(hits) -> bool:
    return len(distinct_needles(hits)) >= INDICATOR_LIST_THRESHOLD


def apply_hits(facts, hits: Iterable[Tuple[int, bytes]], evidence: Dict[str, List[str]], strict: bool = False):
    hits = list(hits)
    if facts.name.lower() in EXPECTED_INPUT_HOLDERS or os.path.basename(facts.exe or "").lower() in EXPECTED_INPUT_HOLDERS:
        hits = [h for h in hits if classify_hit(h[1])[0] == "host"]
    if hits and not strict and looks_like_indicator_list(hits):
        n = len(distinct_needles(hits))
        evidence.setdefault("_notes", []).append(
            f"{n} different LLM/webhook/keylogger indicator strings in memory: looks like an indicator list "
            f"(security tool or config), not live use. Not scored; rerun with --strict to score.")
        return
    hosts = set(facts.remote_hosts)
    for addr, raw in hits:
        kind, value = classify_hit(raw)
        if kind == "host":
            if value not in hosts:
                hosts.add(value)
                rule = "llm_api" if indicators.host_matches(value, indicators.LLM_API_HOSTS) else "webhook_unexpected"
                evidence.setdefault(rule, []).append(f"'{value}' string @ {addr:#x}")
        else:
            facts.input_monitoring = True
            item = f"'{value}' string @ {addr:#x}"
            label = f"{value} in private memory"
            if label not in facts.input_evidence and len(facts.input_evidence) < 6:
                facts.input_evidence.append(label)
            if len(evidence.get("input_monitoring", [])) < 6:
                evidence.setdefault("input_monitoring", []).append(item)
    facts.remote_hosts = sorted(hosts)


def scan_regions(context, layer_name: str, regions: List[Tuple[int, int]], needles: List[bytes], progress=None):
    layer = context.layers[layer_name]
    sections, total = [], 0
    for start, size in regions:
        if size <= 0 or size > MAX_REGION:
            continue
        if total + size > MAX_PER_PROCESS:
            break
        sections.append((start, size))
        total += size
    if not sections:
        return []
    hits = []
    try:
        for offset, raw in layer.scan(context=context, scanner=scanners.MultiStringScanner(needles),
                                      sections=sections, progress_callback=progress):
            hits.append((offset, raw))
            if len(hits) > 500:
                break
    except exceptions.InvalidAddressException:
        pass
    return hits


# ============================================================================ Windows
class MambaScan(interfaces.plugins.PluginInterface):
    """Scores Windows processes for the BlackMamba pattern (LLM API + in-memory code +
    keyboard monitoring + webhook exfiltration) and explains every point."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        from volatility3.plugins.windows import pslist
        return [
            requirements.ModuleRequirement(name="kernel", description="Windows kernel",
                                           architectures=["Intel32", "Intel64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3, 0, 0)),
            requirements.ListRequirement(name="pid", element_type=int, optional=True,
                                         description="Deep-scan only these PIDs"),
            requirements.BooleanRequirement(name="scan-all", default=False, optional=True,
                                            description="Deep-scan every process, not only interpreters/packaged/user-path ones"),
            requirements.IntRequirement(name="min-score", default=1, optional=True,
                                        description="Hide processes scoring below this (0 shows all)"),
            requirements.BooleanRequirement(name="strict", default=False, optional=True,
                                            description="Score indicator-list-like memory too (more false positives)"),
        ]

    def _imports(self, proc, layer_name, kernel) -> Set[str]:
        import io
        import pefile
        from volatility3.framework.symbols import intermed
        from volatility3.framework.symbols.windows.extensions import pe
        names: Set[str] = set()
        try:
            peb = self.context.object(kernel.symbol_table_name + constants.BANG + "_PEB",
                                      layer_name=layer_name, offset=proc.Peb)
            pe_table = intermed.IntermediateSymbolTable.create(self.context, self.config_path, "windows", "pe",
                                                               class_types=pe.class_types)
            dos = self.context.object(pe_table + constants.BANG + "_IMAGE_DOS_HEADER",
                                      offset=peb.ImageBaseAddress, layer_name=layer_name)
            buf = io.BytesIO()
            for off, data in dos.reconstruct():
                buf.seek(off)
                buf.write(data)
            pobj = pefile.PE(data=buf.getvalue(), fast_load=True)
            pobj.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
            for entry in getattr(pobj, "DIRECTORY_ENTRY_IMPORT", []):
                for imp in entry.imports:
                    if imp.name:
                        names.add(imp.name.decode(errors="replace"))
        except Exception as e:  # PE pages are often paged out; that's normal
            vollog.debug(f"imports unavailable for pid {proc.UniqueProcessId}: {e}")
        return names

    def _generator(self):
        from volatility3.plugins.windows import pslist
        kernel = self.context.modules[self.config["kernel"]]
        only = set(self.config.get("pid") or [])
        procs = list(pslist.PsList.list_processes(self.context, self.config["kernel"]))
        names = {}
        paths = {}
        for p in procs:
            try:
                names[int(p.UniqueProcessId)] = p.ImageFileName.cast("string", max_length=p.ImageFileName.vol.count, errors="replace")
            except exceptions.InvalidAddressException:
                pass
        needles = build_needles(utf16=True)
        min_score = self.config.get("min-score", 1)
        for proc in procs:
            pid = int(proc.UniqueProcessId)
            if only and pid not in only:
                continue
            try:
                layer_name = proc.add_process_layer()
            except exceptions.InvalidAddressException:
                continue
            name = names.get(pid, "?")
            cmd, exe, dlls = "", "", []
            try:
                params = proc.get_peb().ProcessParameters
                cmd = params.CommandLine.get_string()
                exe = params.ImagePathName.get_string()
            except (exceptions.InvalidAddressException, AttributeError):
                pass
            try:
                dlls = [m.FullDllName.get_string() for m in proc.load_order_modules()]
            except exceptions.InvalidAddressException:
                pass
            paths[pid] = exe
            ppid = int(proc.InheritedFromUniqueProcessId)
            lower_dlls = [d.lower() for d in dlls if d]
            frozen = any(any(h in d for h in indicators.FROZEN_PYTHON_HINTS) for d in lower_dlls) or (
                not scoring.is_interpreter(name) and any(any(h in d for h in indicators.EMBEDDED_PYTHON_HINTS) for d in lower_dlls))
            facts = new_facts(pid=pid, ppid=ppid, name=name, exe=exe, cmdline=split_cmdline(cmd) or [name],
                              parent_name=names.get(ppid, ""), frozen_python=frozen)
            facts.parent_exe = paths.get(ppid, "")
            facts.parent_signed = trusted_location(facts.parent_exe)
            evidence: Dict[str, List[str]] = {}
            if frozen:
                evidence["frozen_python"] = [d for d in dlls if "python" in d.lower() or "_mei" in d.lower()][:2]
            if only or (name.lower() not in NO_STRING_SCAN and (self.config.get("scan-all") or is_candidate(facts))):
                regions = []
                try:
                    for vad in proc.get_vad_root().traverse():
                        if vad.get_private_memory() == 1:
                            regions.append((vad.get_start(), vad.get_size()))
                except exceptions.InvalidAddressException:
                    pass
                apply_hits(facts, scan_regions(self.context, layer_name, regions, needles, self._progress_callback), evidence,
                           strict=self.config.get("strict", False))
                hooks = sorted(self._imports(proc, layer_name, kernel) & KEYBOARD_IMPORTS)
                if hooks:
                    facts.input_monitoring = True
                    facts.input_evidence.append("imports " + ", ".join(hooks))
                    evidence.setdefault("input_monitoring", []).insert(0, "IAT imports " + ", ".join(hooks))
            flag = scoring.inline_code_flag(facts.name, facts.cmdline)
            if flag:
                evidence["inline_code"] = [f"command line uses {flag}"]
            yield from score_rows(facts, evidence, min_score)

    def run(self):
        return renderers.TreeGrid(COLUMNS, self._generator())


# ============================================================================ Linux
class LinuxMambaScan(interfaces.plugins.PluginInterface):
    """Scores Linux processes for the BlackMamba pattern (LLM API + in-memory code +
    input-device monitoring + webhook exfiltration) and explains every point."""

    _required_framework_version = (2, 13, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        from volatility3.plugins.linux import pslist
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["Intel32", "Intel64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
            requirements.ListRequirement(name="pid", element_type=int, optional=True, description="Deep-scan only these PIDs"),
            requirements.BooleanRequirement(name="scan-all", default=False, optional=True,
                                            description="Deep-scan every process, not only interpreters/packaged/user-path ones"),
            requirements.IntRequirement(name="min-score", default=1, optional=True,
                                        description="Hide processes scoring below this (0 shows all)"),
            requirements.BooleanRequirement(name="strict", default=False, optional=True,
                                            description="Score indicator-list-like memory too (more false positives)"),
        ]

    def _cmdline(self, task, layer) -> List[str]:
        try:
            start, end = int(task.mm.arg_start), int(task.mm.arg_end)
            if not 0 < end - start <= 65536:
                return []
            raw = self.context.layers[layer].read(start, end - start, pad=True)
            return [a for a in raw.decode("utf-8", errors="replace").split("\x00") if a != ""] or []
        except exceptions.InvalidAddressException:
            return []

    def _generator(self):
        from volatility3.framework.symbols import linux
        from volatility3.plugins.linux import pslist
        vmlinux = self.context.modules[self.config["kernel"]]
        only = set(self.config.get("pid") or [])
        min_score = self.config.get("min-score", 1)
        needles = build_needles(utf16=False)
        tasks = [t for t in pslist.PsList.list_tasks(self.context, self.config["kernel"]) if t.mm]
        info = {}
        for t in tasks:
            pid = int(t.pid)
            name = t.comm.cast("string", max_length=t.comm.vol.count, errors="replace")
            exe = ""
            try:
                if t.mm.exe_file:
                    exe = linux.LinuxUtilities.path_for_file(self.context, t, t.mm.exe_file)
            except exceptions.InvalidAddressException:
                pass
            info[pid] = (name, exe)
        for task in tasks:
            pid = int(task.pid)
            if only and pid not in only:
                continue
            name, exe = info[pid]
            ppid = int(task.real_parent.pid) if task.real_parent else 0
            try:
                layer = task.add_process_layer()
            except exceptions.InvalidAddressException:
                layer = None
            if layer is None:
                continue
            cmd = self._cmdline(task, layer)
            # The interpreter name is the basename of argv[0] or exe; comm can be truncated.
            proc_name = os.path.basename(exe) if exe else name
            files, anon = [], []
            try:
                for vma in task.mm.get_vma_iter():
                    start, size = int(vma.vm_start), int(vma.vm_end - vma.vm_start)
                    fname = None
                    try:
                        if vma.vm_file:
                            fname = linux.LinuxUtilities.path_for_file(self.context, task, vma.vm_file)
                    except exceptions.InvalidAddressException:
                        pass
                    if fname:
                        files.append(fname)
                    else:
                        anon.append((start, size))
            except exceptions.InvalidAddressException:
                pass
            lower = [f.lower() for f in files]
            frozen = any(any(h in f for h in indicators.FROZEN_PYTHON_HINTS) for f in lower) or (
                not scoring.is_interpreter(proc_name) and any(any(h in f for h in indicators.EMBEDDED_PYTHON_HINTS) for f in lower))
            pname, pexe = info.get(ppid, ("", ""))
            facts = new_facts(pid=pid, ppid=ppid, name=proc_name, exe=exe, cmdline=cmd or [proc_name],
                              parent_name=pname, frozen_python=frozen)
            facts.parent_exe = pexe
            facts.parent_signed = trusted_location(pexe)
            evidence: Dict[str, List[str]] = {}
            if frozen:
                evidence["frozen_python"] = [f for f in files if "python" in f.lower() or "_mei" in f.lower()][:2]
            # open file descriptors: real input devices, or the simulator's lab marker
            try:
                symtab = task.vol.type_name.split(constants.BANG)[0]
                for fd_num, _filp, path in linux.LinuxUtilities.files_descriptors_for_process(self.context, symtab, task) or []:
                    path = str(path)
                    if (path.startswith("/dev/input/") or path == "/dev/uinput") and name.lower() not in EXPECTED_INPUT_HOLDERS:
                        facts.input_monitoring = True
                        facts.input_evidence.append(f"fd {fd_num} -> {path}")
                        evidence.setdefault("input_monitoring", []).append(f"fd {fd_num} -> {path}")
                    elif SIMULATOR_INPUT_MARKER in path:
                        facts.input_monitoring = True
                        facts.input_evidence.append(f"SIMULATED marker fd {fd_num}")
                        evidence.setdefault("input_monitoring", []).append(f"SIMULATED lab marker fd {fd_num} -> {path}")
            except exceptions.InvalidAddressException:
                pass
            if only or (proc_name.lower() not in NO_STRING_SCAN and (self.config.get("scan-all") or is_candidate(facts))):
                apply_hits(facts, scan_regions(self.context, layer, anon, needles, self._progress_callback), evidence,
                           strict=self.config.get("strict", False))
            flag = scoring.inline_code_flag(facts.name, facts.cmdline)
            if flag:
                evidence["inline_code"] = [f"argv uses {flag}"]
            yield from score_rows(facts, evidence, min_score)

    def run(self):
        return renderers.TreeGrid(COLUMNS, self._generator())
