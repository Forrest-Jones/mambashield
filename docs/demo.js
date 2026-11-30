// Client-side mirror of mambashield/scoring.py. Weights are kept in sync by tests/test_weights_sync.py.
const WEIGHTS = {"llm_api": 15, "webhook_unexpected": 25, "input_monitoring": 20, "inline_code": 20, "frozen_python": 10, "unsigned_parent_spawns_interpreter": 15, "user_writable_exe": 5, "exec_from_memory": 15, "combo_llm_plus_input": 30, "combo_llm_plus_exec": 20, "combo_input_plus_webhook": 30};
const LEVELS = [[80, "critical"], [55, "high"], [30, "medium"], [1, "low"], [0, "clean"]];

const SIGNALS = [
  {id: "llm_api", label: "Calls an LLM API", hint: "api.openai.com, api.anthropic.com, …", mitre: "T1102"},
  {id: "webhook_unexpected", label: "Posts to a chat webhook", hint: "Teams / Slack / Discord / Telegram webhook", mitre: "T1567"},
  {id: "input_monitoring", label: "Watches the keyboard", hint: "keyboard hook, /dev/input, X RECORD", mitre: "T1056.001"},
  {id: "inline_code", label: "Runs code that isn't on disk", hint: "python -c, stdin, deleted script", mitre: "T1059"},
  {id: "exec_from_memory", label: "exec()s a fetched string", hint: "EDR/AMSI saw dynamic code", mitre: "T1620"},
  {id: "frozen_python", label: "Packaged Python .exe", hint: "PyInstaller / Nuitka", mitre: "T1027.002"},
  {id: "unsigned_parent_spawns_interpreter", label: "Unsigned parent spawned it", hint: "e.g. invoice_viewer.exe → python", mitre: "T1204"},
  {id: "user_writable_exe", label: "Runs from Temp / Downloads", hint: "user-writable path", mitre: ""},
  {id: "expected_client", label: "It's the official app (browser, Teams, IDE)", hint: "turns off network signals", mitre: "", neutral: true},
];

const REASONS = {
  llm_api: "Talks to an LLM API from a process that isn't a browser, chat app or IDE.",
  webhook_unexpected: "Posts to a chat webhook without being the official client. BlackMamba exfiltrated keystrokes to a Teams webhook.",
  input_monitoring: "Can see what you type.",
  inline_code: "Interpreter is running code passed as a string, with no script file on disk.",
  exec_from_memory: "Telemetry shows code executed from a runtime string.",
  frozen_python: "Packaged Python executable: the same delivery form as the BlackMamba PoC.",
  unsigned_parent_spawns_interpreter: "An unsigned or unknown program launched the interpreter.",
  user_writable_exe: "Runs from a user-writable folder.",
  combo_llm_plus_input: "COMBO: fetches from an LLM API and watches the keyboard.",
  combo_llm_plus_exec: "COMBO: calls an LLM API and runs code that never touched disk.",
  combo_input_plus_webhook: "COMBO: watches the keyboard and posts to a webhook: capture, then exfiltrate.",
};

const PRESETS = {
  blackmamba: ["llm_api", "webhook_unexpected", "input_monitoring", "inline_code", "exec_from_memory", "frozen_python", "unsigned_parent_spawns_interpreter"],
  notebook: ["llm_api"],
  teams: ["webhook_unexpected", "expected_client"],
  ci: ["webhook_unexpected"],
  dropper: ["inline_code", "unsigned_parent_spawns_interpreter", "user_writable_exe"],
  clear: [],
};

function scoreSignals(on) {
  const s = new Set(on);
  if (s.has("expected_client")) { s.delete("llm_api"); s.delete("webhook_unexpected"); s.delete("user_writable_exe"); }
  s.delete("expected_client");
  const fired = [...s].filter(k => k in WEIGHTS && !k.startsWith("combo"));
  const has = k => fired.includes(k);
  if (has("llm_api") && has("input_monitoring")) fired.push("combo_llm_plus_input");
  if (has("llm_api") && (has("inline_code") || has("exec_from_memory"))) fired.push("combo_llm_plus_exec");
  if (has("input_monitoring") && has("webhook_unexpected")) fired.push("combo_input_plus_webhook");
  const raw = fired.reduce((a, k) => a + WEIGHTS[k], 0);
  const score = Math.min(100, raw);
  const level = LEVELS.find(([t]) => score >= t)[1];
  return {score, raw, level, fired};
}

function render() {
  const on = [...document.querySelectorAll("#signals input:checked")].map(i => i.value);
  const r = scoreSignals(on);
  const gauge = document.getElementById("gauge");
  gauge.style.setProperty("--p", r.score);
  gauge.dataset.level = r.level;
  document.getElementById("score").textContent = r.score;
  document.getElementById("level").textContent = r.level.toUpperCase();
  const list = document.getElementById("why");
  list.innerHTML = "";
  if (!r.fired.length) {
    list.innerHTML = '<li class="ok">No suspicious behavior. Nothing to do.</li>';
  }
  for (const k of r.fired) {
    const li = document.createElement("li");
    if (k.startsWith("combo")) li.className = "combo";
    li.innerHTML = `<b>+${WEIGHTS[k]}</b> ${REASONS[k]}`;
    list.appendChild(li);
  }
  const act = document.getElementById("action");
  act.textContent = {
    critical: "MambaShield would ask you: suspend or kill this process? Nothing happens unless you type the confirmation.",
    high: "MambaShield would ask you whether to suspend it, and save an evidence report.",
    medium: "Flagged for review. Check who launched it and why it talks to these services.",
    low: "Logged. One signal alone is normal (lots of legit apps call LLM APIs).",
    clean: "Nothing flagged.",
  }[r.level];
}

function build() {
  const box = document.getElementById("signals");
  for (const s of SIGNALS) {
    const l = document.createElement("label");
    l.className = s.neutral ? "sig neutral" : "sig";
    l.innerHTML = `<input type="checkbox" value="${s.id}"><span><b>${s.label}</b><small>${s.hint}${s.mitre ? " · " + s.mitre : ""}</small></span>`;
    box.appendChild(l);
  }
  box.addEventListener("change", render);
  document.querySelectorAll("[data-preset]").forEach(b => b.addEventListener("click", () => {
    const want = new Set(PRESETS[b.dataset.preset]);
    box.querySelectorAll("input").forEach(i => i.checked = want.has(i.value));
    document.querySelectorAll("[data-preset]").forEach(x => x.classList.toggle("active", x === b));
    render();
  }));
  document.querySelectorAll(".tabs button").forEach(b => b.addEventListener("click", () => {
    const g = b.closest(".tabbed");
    g.querySelectorAll(".tabs button").forEach(x => x.classList.toggle("active", x === b));
    g.querySelectorAll(".pane").forEach(p => p.hidden = p.id !== b.dataset.tab);
  }));
  document.querySelectorAll("[data-copy]").forEach(b => b.addEventListener("click", () => {
    navigator.clipboard?.writeText(document.getElementById(b.dataset.copy).innerText);
    b.textContent = "Copied"; setTimeout(() => b.textContent = "Copy", 1200);
  }));
  const start = new URLSearchParams(location.search).get("preset") || "blackmamba";
  document.querySelector(`[data-preset="${start}"]`)?.click();
}

if (typeof document !== "undefined") document.addEventListener("DOMContentLoaded", build);
if (typeof module !== "undefined") module.exports = {scoreSignals, WEIGHTS};
