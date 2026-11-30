"""Static indicator lists. Domains are matched as exact host or subdomain."""

LLM_API_HOSTS = [
    "api.openai.com",
    "openai.azure.com",          # *.openai.azure.com
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
    "api.mistral.ai",
    "api.cohere.ai",
    "api.cohere.com",
    "api.groq.com",
    "api.together.xyz",
    "api.together.ai",
    "api.deepseek.com",
    "api.x.ai",
    "openrouter.ai",
    "api.perplexity.ai",
    "api-inference.huggingface.co",
    "router.huggingface.co",
    "api.fireworks.ai",
    "bedrock-runtime.amazonaws.com",  # *.bedrock-runtime.<region>.amazonaws.com handled by suffix
]

WEBHOOK_HOSTS = [
    "webhook.office.com",        # Teams incoming webhooks: <tenant>.webhook.office.com
    "outlook.office.com",        # legacy Teams connector URLs (/webhook/...)
    "logic.azure.com",           # Teams Workflows (Power Automate) webhook triggers
    "environment.api.powerplatform.com",
    "hooks.slack.com",
    "discord.com",               # /api/webhooks/...
    "discordapp.com",
    "api.telegram.org",
    "webhook.site",
    "pipedream.net",
    "requestbin.net",
    "hooks.zapier.com",
    "ntfy.sh",
]

# Processes that legitimately talk to chat/webhook/LLM services all day.
EXPECTED_CLIENTS = {
    "chrome", "chrome.exe", "msedge", "msedge.exe", "firefox", "firefox.exe",
    "safari", "brave", "brave.exe", "opera", "opera.exe", "arc", "vivaldi",
    "teams", "teams.exe", "ms-teams", "ms-teams.exe", "slack", "slack.exe",
    "discord", "discord.exe", "telegram", "telegram.exe", "telegram desktop",
    "outlook.exe", "code", "code.exe", "cursor", "cursor.exe", "chatgpt", "chatgpt.exe",
    "claude", "claude.exe",
}

INTERPRETERS = {
    "python", "python3", "pythonw", "python.exe", "pythonw.exe", "py.exe",
    "node", "node.exe", "deno", "bun", "ruby", "perl", "php",
    "powershell.exe", "pwsh", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "osascript",
}

# Arguments that mean "run code from a string, not a file on disk".
INLINE_CODE_FLAGS = {
    "python": ["-c", "-"],
    "node": ["-e", "--eval", "-p", "--print", "-"],
    "deno": ["eval"],
    "bun": ["-e", "--eval"],
    "ruby": ["-e"],
    "perl": ["-e", "-E"],
    "php": ["-r"],
    "powershell": ["-command", "-c", "-encodedcommand", "-enc", "-e", "-ec"],
    "pwsh": ["-command", "-c", "-encodedcommand", "-enc", "-e", "-ec"],
    "osascript": ["-e"],
}

# Shared-object / module names that indicate keyboard or input monitoring.
INPUT_MONITOR_MODULE_HINTS = [
    "libxtst",          # X11 RECORD / XTest extension (global key capture on X11)
    "libevdev",
    "libinput.so",
    "pynput", "keyboard", "pyhook", "pyxhook", "evdev",
    "hid.dll",
    "inputmonitoring",
]

# Paths that indicate PyInstaller / py2exe / Nuitka "compiled" Python executables.
FROZEN_PYTHON_HINTS = ["/_mei", "\\_mei", "pyinstaller", "nuitka", "py2exe"]
# Embedded Python runtime loaded by a binary that is not itself named python.
EMBEDDED_PYTHON_HINTS = ["libpython3", "python3.dll", "python31", "python39.dll"]

USER_WRITABLE_PREFIXES = [
    "/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/users/", "/root/",
    "c:\\users\\", "c:\\programdata\\", "c:\\windows\\temp\\",
]


def host_matches(host: str, patterns) -> str | None:
    """Return the matching pattern if host equals or is a subdomain of a pattern."""
    if not host:
        return None
    h = host.lower().rstrip(".")
    for p in patterns:
        if h == p or h.endswith("." + p):
            return p
    # Bedrock / Azure regional forms: bedrock-runtime.us-east-1.amazonaws.com
    if "bedrock-runtime." in h and h.endswith(".amazonaws.com") and "bedrock-runtime.amazonaws.com" in patterns:
        return "bedrock-runtime.amazonaws.com"
    return None
