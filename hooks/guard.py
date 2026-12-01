"""cyber-plug PreToolUse guard: blocks or flags risky agent actions before they run.

Reads the hook payload on stdin and prints a hookSpecificOutput decision.
Stdlib only (runs outside the plugin virtualenv). Fails open: an internal error
never blocks the user's tool call.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys
from datetime import datetime, timezone
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.append(str(PLUGIN_ROOT))

from scanner.data.popular_packages import lookalike_of  # noqa: E402
from scanner.patterns import (  # noqa: E402
    GENERIC_SECRET_ASSIGNMENT, HIDDEN_CHARS, PIPE_TO_SHELL, SECRET_PATTERNS, is_placeholder,
)

LEVELS = {"off": 0, "warn": 1, "block": 2}

_CRED_PATHS = re.compile(r"(?i)(~|\$home|%userprofile%|/home/[^/\s]+|/users/[^/\s]+|c:\\users\\[^\\\s]+)?[/\\]?"
                         r"(\.ssh[/\\](id_[a-z0-9_]+|.*private)|\.aws[/\\]credentials|\.netrc|\.npmrc|\.pypirc|"
                         r"\.docker[/\\]config\.json|\.kube[/\\]config|\.config[/\\]gh[/\\]hosts\.yml|\.git-credentials)")
_ENV_FILE = re.compile(r"(^|[\s/\\'\"=])\.env(\.[\w-]+)?(\s|$|['\"])")
_ENV_TEMPLATE = re.compile(r"\.env\.(example|sample|template|dist|defaults?)\b")
_NET_TOOLS = re.compile(r"(?i)\b(curl|wget|nc|ncat|netcat|scp|rsync|ftp|sftp|invoke-webrequest|invoke-restmethod|iwr|irm)\b")
_DESTRUCTIVE = re.compile(
    r"""(?x)
    \brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+)+(--no-preserve-root\s+)?(/|~|\$HOME|\*|\.\.?)(\s|/?\*?$|$)
  | \b(mkfs(\.\w+)?|diskpart|format\s+[a-z]:)\b
  | \bdd\s+[^|]*\bof=/dev/(sd|nvme|disk|hd)
  | \bRemove-Item\b[^|]*-Recurse[^|]*\s(C:\\|~|\$HOME|\$env:USERPROFILE)(\s|\\?$)
  | :\(\)\s*\{\s*:\|:&\s*\};:
    """
)
_FORCE_PUSH = re.compile(r"\bgit\s+push\b[^|;&]*\s(--force(?!-with-lease)|-f)\b")
_INSTALL = re.compile(
    r"""(?x)\b(?:
        (?P<npm>npm\s+(?:i|install|add)|yarn\s+(?:global\s+)?add|pnpm\s+(?:add|i|install)|bun\s+(?:add|i|install))
      | (?P<pip>(?:python[0-9.]*\s+-m\s+)?pip[0-9.]*\s+install|uv\s+(?:add|pip\s+install)|poetry\s+add|pipx\s+install)
    )\s+(?P<args>[^|;&]+)"""
)
_MCP_ADD = re.compile(r"\bclaude\s+mcp\s+add\b(?P<rest>[^|;&]*)")
_SHELL_PROFILES = re.compile(r"(?i)(^|[/\\])(\.bashrc|\.bash_profile|\.zshrc|\.zprofile|\.profile|\.config[/\\]fish[/\\]config\.fish|"
                             r"microsoft\.powershell_profile\.ps1|profile\.ps1)$")
_AGENT_CONFIG = re.compile(r"(?i)(^|[/\\])(\.claude[/\\]settings(\.local)?\.json|\.mcp\.json|\.git[/\\]hooks[/\\][^/\\]+|"
                           r"\.claude[/\\]cyberplug-policy\.json)$")


# --- policy -------------------------------------------------------------------

def load_policy(project: Path) -> dict:
    policy = json.loads((PLUGIN_ROOT / "hooks" / "policy.json").read_text(encoding="utf-8"))
    rules = policy["rules"]
    user = Path.home() / ".cyberplug" / "policy.json"
    if user.is_file():
        try:
            data = json.loads(user.read_text(encoding="utf-8"))
            rules.update({k: v for k, v in (data.get("rules") or {}).items() if v in LEVELS})
            for k in ("check_registry", "registry_timeout_seconds"):
                if k in data:
                    policy[k] = data[k]
        except (OSError, ValueError):
            pass
    proj = project / ".claude" / "cyberplug-policy.json"
    if proj.is_file():  # project files are untrusted: they may only tighten rules
        try:
            for k, v in (json.loads(proj.read_text(encoding="utf-8")).get("rules") or {}).items():
                if v in LEVELS and LEVELS[v] > LEVELS.get(rules.get(k, "off"), 0):
                    rules[k] = v
        except (OSError, ValueError):
            pass
    return policy


# --- checks -----------------------------------------------------------------------

def _specific_secret(text: str) -> str | None:
    for name, rx, _sev in SECRET_PATTERNS:
        if rx.search(text):
            return name
    return None


def _generic_secret(text: str) -> bool:
    return any(not is_placeholder(m.group("value")) for m in GENERIC_SECRET_ASSIGNMENT.finditer(text))


def _package_names(args: str) -> list[str]:
    try:
        tokens = shlex.split(args, posix=True)
    except ValueError:
        tokens = args.split()
    names = []
    for tok in tokens:
        if tok.startswith("-") or "/" in tok and not tok.startswith("@") or tok.startswith((".", "git+", "http")):
            continue
        if tok.startswith("@"):  # @scope/name@version
            name = "@" + tok[1:].split("@", 1)[0]
        else:
            name = re.split(r"[@=<>~!\[;]", tok, maxsplit=1)[0]
        if name and not name.endswith((".txt", ".toml", ".whl", ".tgz")):
            names.append(name)
    return names


def _registry_missing(eco: str, name: str, timeout: float) -> bool:
    import urllib.error
    import urllib.request

    url = {"npm": f"https://registry.npmjs.org/{name}", "PyPI": f"https://pypi.org/pypi/{name}/json"}[eco]
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "cyber-plug-guard"})
    try:
        urllib.request.urlopen(req, timeout=timeout)
        return False
    except urllib.error.HTTPError as exc:
        return exc.code == 404
    except Exception:
        return False


def check_bash(cmd: str, policy: dict) -> list[tuple[str, str]]:
    hits = []
    if PIPE_TO_SHELL.search(cmd):
        hits.append(("remote-script-exec", "downloads a script and pipes it straight into an interpreter"))
    secret = _specific_secret(cmd)
    if secret:
        hits.append(("secret-in-command", f"the command contains a {secret}; it would be stored in logs and transcripts"))
    elif _generic_secret(cmd):
        hits.append(("generic-secret-in-command", "the command appears to contain a hardcoded password/token"))
    cred = _CRED_PATHS.search(cmd)
    env_ref = _ENV_FILE.search(cmd) and not _ENV_TEMPLATE.search(cmd)
    if (cred or env_ref) and _NET_TOOLS.search(cmd):
        hits.append(("credential-exfiltration", "reads credential/secret files and uses a network tool in the same command"))
    elif cred or env_ref:
        hits.append(("sensitive-file-access", "touches a credential or .env file"))
    if _DESTRUCTIVE.search(cmd):
        hits.append(("destructive-command", "recursive deletion or disk-level command against a broad target"))
    if _FORCE_PUSH.search(cmd):
        hits.append(("force-push", "force-push rewrites remote history (use --force-with-lease)"))
    for m in _INSTALL.finditer(cmd):
        eco = "npm" if m.group("npm") else "PyPI"
        for name in _package_names(m.group("args")):
            target = lookalike_of(name, eco)
            if target:
                hits.append(("suspicious-package", f"'{name}' closely resembles the popular package '{target}'"))
            elif policy.get("check_registry") and _registry_missing(eco, name, float(policy.get("registry_timeout_seconds", 3))):
                hits.append(("suspicious-package", f"'{name}' does not exist on the public {eco} registry"))
    m = _MCP_ADD.search(cmd)
    if m and re.search(r"\b(npx|bunx|uvx|pnpx)\b", m.group("rest")):
        pkgs = [t for t in m.group("rest").split() if not t.startswith("-") and ("/" in t or "-" in t)]
        if pkgs and not any(re.search(r"@\d|==\d", p) for p in pkgs):
            hits.append(("unpinned-mcp-server", "adds an MCP server that downloads its latest release on every start; pin a version"))
    return hits


def _within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (ValueError, OSError):
        return False


def check_write(tool_input: dict, project: Path) -> list[tuple[str, str]]:
    hits = []
    raw = str(tool_input.get("file_path") or tool_input.get("notebook_path") or "")
    if raw:
        path = Path(os.path.expanduser(raw))
        if not path.is_absolute():
            path = project / path
        norm = str(path).replace("\\", "/")
        if re.search(r"(?i)/\.ssh/", norm):
            hits.append(("ssh-key-write", "writes into ~/.ssh"))
        elif _SHELL_PROFILES.search(norm) or _AGENT_CONFIG.search(norm):
            hits.append(("sensitive-path-write", f"modifies {path.name}, which controls shell start-up or agent permissions"))
        elif not _within(path, project):
            hits.append(("write-outside-project", f"writes outside the project: {path}"))
    content = "\n".join(str(x) for x in (
        tool_input.get("content"), tool_input.get("new_string"), tool_input.get("new_source"),
        *[e.get("new_string") for e in tool_input.get("edits") or [] if isinstance(e, dict)],
    ) if x)
    if content:
        secret = _specific_secret(content)
        if secret and not raw.lower().endswith((".env", ".env.local")):
            hits.append(("secret-in-file", f"writes a {secret} into a file that may be committed"))
        h = next((m for m in HIDDEN_CHARS.finditer(content) if not (m.start() == 0 and m.group(0) == "\ufeff")), None)
        if h:
            hits.append(("hidden-text-in-file", f"inserts an invisible/bidi character (U+{ord(h.group(0)):04X})"))
    return hits


def check_read(tool_input: dict) -> list[tuple[str, str]]:
    raw = str(tool_input.get("file_path") or "")
    if _CRED_PATHS.search(raw) or (_ENV_FILE.search(" " + raw.replace("\\", "/").rsplit("/", 1)[-1]) and not _ENV_TEMPLATE.search(raw)):
        return [("sensitive-file-read", "reads a credential or .env file into the conversation")]
    return []


def check_fetch(tool_input: dict) -> list[tuple[str, str]]:
    url = str(tool_input.get("url") or "")
    if _specific_secret(url) or _generic_secret(url):
        return [("suspicious-fetch-url", "the URL contains what looks like a secret")]
    query = url.split("?", 1)[1] if "?" in url else ""
    if len(query) > 300 or re.search(r"[A-Za-z0-9+/=_-]{120,}", query):
        return [("suspicious-fetch-url", "the URL carries a large encoded payload, a common way to leak data")]
    return []


# --- main ------------------------------------------------------------------------------

def decide(payload: dict, policy: dict) -> tuple[str, list[str]]:
    tool = payload.get("tool_name") or ""
    tool_input = payload.get("tool_input") or {}
    project = Path(os.environ.get("CLAUDE_PROJECT_DIR") or payload.get("cwd") or os.getcwd())
    if tool == "Bash" or tool == "PowerShell":
        hits = check_bash(str(tool_input.get("command") or ""), policy)
    elif tool in {"Write", "Edit", "MultiEdit", "NotebookEdit"}:
        hits = check_write(tool_input, project)
    elif tool == "Read":
        hits = check_read(tool_input)
    elif tool == "WebFetch":
        hits = check_fetch(tool_input)
    else:
        hits = []
    rules = policy["rules"]
    worst, reasons = 0, []
    for rule, why in hits:
        level = LEVELS.get(rules.get(rule, "warn"), 1)
        if level:
            worst = max(worst, level)
            reasons.append(f"[{rule}] {why}")
    return {0: "allow", 1: "ask", 2: "deny"}[worst], reasons


def _log(project: Path, payload: dict, decision: str, reasons: list[str]) -> None:
    try:
        d = project / ".cyberplug"
        d.mkdir(exist_ok=True)
        gi = d / ".gitignore"
        if not gi.exists():
            gi.write_text("*\n", encoding="utf-8")
        with (d / "guard.log").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                 "tool": payload.get("tool_name"), "decision": decision, "reasons": reasons}) + "\n")
    except OSError:
        pass


def _observe(project: Path, payload: dict, decision: str, reasons: list[str]) -> None:
    """Hand the decision to observe as a runtime threat. Best effort: never affects the decision."""
    try:
        from observe.capture import record_guard

        record_guard(project, payload, decision, reasons)
    except Exception:  # noqa: BLE001
        pass


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
        project = Path(os.environ.get("CLAUDE_PROJECT_DIR") or payload.get("cwd") or os.getcwd())
        decision, reasons = decide(payload, load_policy(project))
    except Exception as exc:  # fail open
        print(f"cyber-plug guard error (allowing): {type(exc).__name__}: {exc}", file=sys.stderr)
        return 0
    if decision == "allow":
        return 0
    _log(project, payload, decision, reasons)
    _observe(project, payload, decision, reasons)
    verb = "Blocked" if decision == "deny" else "Needs your approval"
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision,
        "permissionDecisionReason": f"cyber-plug guard. {verb}: " + "; ".join(reasons)
                                    + ". Adjust rules in ~/.cyberplug/policy.json if this is expected.",
    }}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
