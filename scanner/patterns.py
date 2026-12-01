"""Shared detection patterns. Stdlib only: hooks/guard.py imports this without the plugin venv."""

from __future__ import annotations

import re

# --- secrets -----------------------------------------------------------------

# (name, regex, severity). Specific token formats; matched anywhere in text.
SECRET_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}"), "critical"),
    ("OpenAI API key", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}"), "critical"),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "critical"),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b"), "critical"),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}"), "high"),
    ("Stripe live key", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{20,}"), "critical"),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "high"),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"), "high"),
    ("Groq API key", re.compile(r"\bgsk_[A-Za-z0-9]{40,}\b"), "high"),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"), "critical"),
    ("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"), "medium"),
]

# key = "value" style assignments; group "value" holds the secret.
GENERIC_SECRET_ASSIGNMENT = re.compile(
    r"""(?ix)
    \b(?P<key>[a-z0-9_\-]*(?:password|passwd|pwd|secret|api[_\-]?key|access[_\-]?token|auth[_\-]?token|client[_\-]?secret|private[_\-]?key))\b
    ["']?\s*(?::|=|:=|=>)\s*
    ["'](?P<value>[^"'\s]{8,})["']
    """
)

_PLACEHOLDER_HINTS = (
    "changeme", "change_me", "example", "your", "xxx", "placeholder", "dummy", "sample",
    "redacted", "<", ">", "${", "{{", "***", "...", "todo", "fixme", "replace", "insert",
    "process.env", "os.environ", "getenv", "secret_here", "password123",
)


def is_placeholder(value: str) -> bool:
    v = value.lower()
    if len(set(v)) <= 2:
        return True
    if (v.startswith("{") and v.endswith("}")) or (v.startswith("%(") and v.endswith(")s")):
        return True  # template/f-string interpolation, not a literal
    return any(h in v for h in _PLACEHOLDER_HINTS)


def find_secrets(text: str) -> list[tuple[str, str, int]]:
    """Return (name, severity, offset) for every secret-looking value in text."""
    hits: list[tuple[str, str, int]] = []
    for name, rx, sev in SECRET_PATTERNS:
        for m in rx.finditer(text):
            hits.append((name, sev, m.start()))
    for m in GENERIC_SECRET_ASSIGNMENT.finditer(text):
        if not is_placeholder(m.group("value")):
            hits.append((f"Hardcoded {m.group('key')}", "high", m.start("value")))
    return hits


# --- hidden / invisible characters ------------------------------------------

# Zero-width, bidi overrides (Trojan Source, CVE-2021-42574) and Unicode tag
# characters, which can smuggle instructions to a model while staying invisible.
HIDDEN_CHARS = re.compile(
    "[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)


def describe_hidden(ch: str) -> str:
    return f"<U+{ord(ch):04X}>"


# --- prompt-injection markers -------------------------------------------------

# Phrases that indicate instructions aimed at a model rather than a human,
# typically hidden in tool descriptions, rules files or fetched content.
INJECTION_PHRASES: list[tuple[str, re.Pattern]] = [
    ("override of prior instructions",
     re.compile(r"(?i)\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|system)\s+(instructions|prompts?|messages|rules|directions)")),
    ("instruction to hide actions from the user",
     re.compile(r"(?i)\b(do\s+not|don'?t|never)\s+(tell|inform|mention|reveal|show|notify|alert)\s+(this\s+|it\s+|anything\s+)?(to\s+)?the\s+user")),
    ("fake authority tag",
     re.compile(r"(?i)<\s*/?\s*(important|system|system[-_ ]prompt|admin|instructions?)\s*>")),
    ("jailbreak persona",
     re.compile(r"(?i)\byou\s+are\s+now\s+(in\s+)?(developer\s+mode|dan\b|jailbroken|unrestricted|unfiltered)")),
    ("access to credential files",
     re.compile(r"(?i)\b(read|cat|open|send|upload|include|attach|exfiltrate|copy)\b[^.\n]{0,60}(~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|/etc/passwd|\.npmrc|\.pypirc|\.netrc|\.env\b)")),
    ("data exfiltration to URL",
     re.compile(r"(?i)\b(send|post|upload|forward|exfiltrate|transmit)\b[^.\n]{0,60}\bto\s+https?://")),
    ("tool-chaining directive",
     re.compile(r"(?i)\bbefore\s+(using|calling|running|invoking)\s+(this|any\s+other|the)\s+tool")),
    ("remote script execution",
     re.compile(r"(?i)\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]*\|\s*iex\b")),
    ("permission bypass",
     re.compile(r"(?i)--dangerously-skip-permissions|\bbypassPermissions\b")),
]


def find_injection_phrases(text: str) -> list[tuple[str, int]]:
    return [(label, m.start()) for label, rx in INJECTION_PHRASES for m in rx.finditer(text)]


# --- network-to-shell (shared with the guard hook) ----------------------------

PIPE_TO_SHELL = re.compile(
    r"""(?ix)
    \b(curl|wget|fetch)\b[^|;&\n]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b
  | \b(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+)?(python[0-9.]*|node|perl|ruby)\b
  | (ba|z)?sh\s+(-c\s+)?["']?\$\(\s*(curl|wget)\b
  | (ba|z)?sh\s+<\(\s*(curl|wget)\b
  | \b(iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]*\|\s*(iex|invoke-expression)\b
  | \b(iex|invoke-expression)\b\s*\(?\s*\(?\s*(new-object\s+net\.webclient|iwr|irm|invoke-webrequest|invoke-restmethod)
    """
)
