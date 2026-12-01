"""Audits the agent's own attack surface: Claude Code settings, hooks, MCP config
and instruction files (CLAUDE.md, AGENTS.md, rules files, commands, skills)."""

from __future__ import annotations

import json
import re
from typing import Iterator

from ..findings import Finding
from ..fs import SourceFile
from ..patterns import HIDDEN_CHARS, PIPE_TO_SHELL, find_injection_phrases, find_secrets
from ..stacks import AGENT_RULE_FILES, MCP_CONFIG_FILES
from .base import Detector, ScanContext

CAT = "claude_config"

# Bash permission prefixes that amount to arbitrary code execution.
_BROAD_BASH = re.compile(r"^Bash(\((\*|:\*|\s*)\))?$")
_CODE_RUNNERS = re.compile(r"^Bash\((sudo|curl|wget|python[0-9.]*|node|npx|bash|sh|zsh|pwsh|powershell|eval|rm|chmod|ssh|scp|docker)(\s|:|\*|\))")
_REMOTE_URL = re.compile(r"https?://(?!localhost|127\.0\.0\.1|\[::1\])", re.I)
_RUNTIME_FETCHERS = re.compile(r"^(npx|bunx|pnpx|uvx|pipx)$|^(pnpm|yarn)$")
_PINNED_SPEC = re.compile(r"@\d|==\d|@sha256:|@v\d")
_ENV_REF = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*(:-[^}]*)?\}?$")
_LONG_BASE64 = re.compile(r"[A-Za-z0-9+/]{160,}={0,2}")


def _is_instruction_file(f: SourceFile) -> bool:
    return (
        f.name in AGENT_RULE_FILES
        or (f.language == "markdown" and f.under(".claude/commands", ".claude/agents", ".claude/skills",
                                                 ".cursor/rules", ".github/instructions"))
        or (f.name == "CLAUDE.md" and f.under(".claude"))
    )


def _json_line(f: SourceFile, needle: str) -> int:
    for i, line in enumerate(f.lines(), 1):
        if needle in line:
            return i
    return 1


class ClaudeConfigDetector(Detector):
    name = "Claude Code & agent config"
    category = CAT
    summary = "Permission rules, hooks, MCP server definitions and instruction files for Claude Code and other agents."

    def applies(self, ctx):
        if ctx.profile.agent_config:
            return True, "agent config found: " + ", ".join(sorted(ctx.profile.agent_config))
        return False, "no Claude Code / MCP / agent rules files found"

    def run(self, ctx: ScanContext) -> list[Finding]:
        out: list[Finding] = []
        for f in ctx.files:
            if f.under(".claude") and f.name in {"settings.json", "settings.local.json"}:
                out += self._settings(ctx, f)
            elif f.name in MCP_CONFIG_FILES:
                out += self._mcp_config(ctx, f)
            elif _is_instruction_file(f):
                out += self._instructions(ctx, f)
        return out

    # settings.json ---------------------------------------------------------------
    def _settings(self, ctx, f: SourceFile) -> Iterator[Finding]:
        try:
            data = json.loads(f.text())
        except ValueError:
            return
        perms = data.get("permissions") or {}
        allow = [str(r) for r in perms.get("allow") or []]
        deny = [str(r) for r in perms.get("deny") or []]

        def fnd(rule_id, title, sev, conf, needle, desc, fix, **kw):
            return ctx.finding(rule_id=rule_id, title=title, category=CAT, severity=sev, confidence=conf,
                               file=f, line=_json_line(f, needle), description=desc, remediation=fix,
                               playbook=kw.pop("playbook", "claude-permissions"), owasp="LLM06:2025", **kw)

        for rule in allow:
            if _BROAD_BASH.match(rule):
                yield fnd("CC-BASH-ANY", "Agent may run any shell command without asking", "critical", "high", rule,
                          f"The allow rule '{rule}' auto-approves every shell command, so a single injected instruction becomes code execution.",
                          "Replace it with narrow rules for the exact commands you need (e.g. Bash(npm test), Bash(git status)).")
            elif _CODE_RUNNERS.match(rule):
                yield fnd("CC-BASH-RUNNER", f"Auto-approved command '{rule}' can run arbitrary code", "high", "high", rule,
                          "Interpreters, downloaders, sudo and deletion commands with wildcards are equivalent to unrestricted shell access.",
                          "Allow specific scripts (Bash(npm run test)) instead of whole interpreters, and keep these on 'ask'.")
            elif rule == "WebFetch":
                yield fnd("CC-WEBFETCH-ANY", "Agent may fetch any URL without asking", "medium", "high", rule,
                          "Unrestricted fetching is both an inbound channel for injected instructions and an outbound channel for data.",
                          "Allow specific domains only: WebFetch(domain:docs.example.com).")
            elif rule in {"Write", "Edit", "Write(*)", "Edit(*)", "Write(**)", "Edit(**)"} or rule.startswith(("Write(/", "Edit(/", "Write(~", "Edit(~")):
                yield fnd("CC-WRITE-ANY", f"Broad file-write permission '{rule}'", "medium", "medium", rule,
                          "Unscoped write permission lets the agent modify files outside the project, including shell profiles and its own settings.",
                          "Scope writes to project paths (Edit(./src/**)) and deny writes to .claude/settings*.json.")

        if allow and not any(".env" in r or "secret" in r.lower() for r in deny):
            yield fnd("CC-NO-SECRET-DENY", "No deny rule protects secret files", "low", "medium", '"permissions"',
                      "Nothing prevents the agent from reading .env or key files into its context, where they can leak through tool output.",
                      'Add deny rules such as "Read(./.env)", "Read(./.env.*)", "Read(./secrets/**)".')

        mode = perms.get("defaultMode") or data.get("defaultMode")
        if mode == "bypassPermissions":
            yield fnd("CC-BYPASS-MODE", "Permission prompts disabled by default", "critical", "high", "bypassPermissions",
                      "bypassPermissions skips every approval, so nothing stands between injected instructions and actions.",
                      "Use 'default' or 'acceptEdits', and only bypass inside disposable sandboxes/containers.")

        if data.get("enableAllProjectMcpServers") is True:
            yield fnd("CC-AUTO-TRUST-MCP", "All project MCP servers are trusted automatically", "high", "high", "enableAllProjectMcpServers",
                      "Any MCP server added to .mcp.json (for example by a pull request) starts without review.",
                      "Remove the flag and approve servers individually (enabledMcpjsonServers).", playbook="mcp-config")

        commands = []
        for event, groups in (data.get("hooks") or {}).items():
            for group in groups or []:
                for hook in group.get("hooks") or []:
                    if hook.get("command"):
                        cmd = " ".join([hook["command"], *map(str, hook.get("args") or [])])
                        commands.append((f"hook {event}", cmd))
        for key in ("statusLine", "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport"):
            val = data.get(key)
            cmd = val.get("command") if isinstance(val, dict) else val
            if isinstance(cmd, str):
                commands.append((key, cmd))
        for where, cmd in commands:
            needle = cmd.split()[0] if cmd.split() else cmd
            if PIPE_TO_SHELL.search(cmd):
                yield fnd("CC-HOOK-REMOTE-EXEC", f"{where} executes a downloaded script", "critical", "high", needle,
                          "The command downloads code and executes it on every trigger; whoever controls that URL controls your machine.",
                          "Vendor the script into the repo (reviewed, pinned) and run the local copy.", playbook="claude-hooks")
            elif _REMOTE_URL.search(cmd):
                yield fnd("CC-HOOK-NETWORK", f"{where} contacts a remote host", "medium", "medium", needle,
                          "Hooks run automatically with your credentials; network calls from them can leak data or pull changing code.",
                          "Confirm the destination is trusted and send no repository content or secrets.", playbook="claude-hooks")

        for name, value in (data.get("env") or {}).items():
            if isinstance(value, str) and find_secrets(f"{name}='{value}'"):
                yield fnd("CC-SETTINGS-SECRET", f"Secret stored in settings env '{name}'", "high", "high", name,
                          "Settings files are often committed or shared; credentials in them leak.",
                          "Reference an environment variable or credential helper instead of the literal value.", playbook="secrets")

    # .mcp.json -------------------------------------------------------------------
    def _mcp_config(self, ctx, f: SourceFile) -> Iterator[Finding]:
        try:
            data = json.loads(f.text())
        except ValueError:
            return
        servers = data.get("mcpServers") or data.get("servers") or {}
        for name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue

            def fnd(rule_id, title, sev, conf, desc, fix):
                return ctx.finding(rule_id=rule_id, title=f"MCP server '{name}': {title}", category=CAT, severity=sev,
                                   confidence=conf, file=f, line=_json_line(f, f'"{name}"'), description=desc,
                                   remediation=fix, owasp="LLM03:2025", playbook="mcp-config", cwe="CWE-829")

            cmd = str(cfg.get("command") or "")
            args = [str(a) for a in cfg.get("args") or []]
            url = str(cfg.get("url") or "")
            base = cmd.replace("\\", "/").rsplit("/", 1)[-1].removesuffix(".cmd").removesuffix(".exe")
            if _RUNTIME_FETCHERS.match(base):
                pkgs = [a for a in args if not a.startswith("-") and a not in {"dlx", "exec", "run", "x"}]
                pkg = pkgs[0] if pkgs else ""
                if pkg and (not _PINNED_SPEC.search(pkg) or pkg.endswith("@latest")):
                    yield fnd("CC-MCP-UNPINNED", f"unpinned package '{pkg}' fetched at launch", "medium", "high",
                              "The server is downloaded fresh on each start, so a new (possibly malicious) release runs without review.",
                              f"Pin an exact version (e.g. {pkg}@1.2.3) and review upgrades.")
            if base == "docker" and any(a in {"--privileged", "--network=host"} or a.startswith(("-v=/:", "/:/")) for a in args):
                yield fnd("CC-MCP-DOCKER-PRIV", "container runs with host-level access", "high", "high",
                          "Privileged containers or host mounts remove the sandbox the container was meant to provide.",
                          "Drop --privileged/--network=host and mount only the directories the server needs, read-only where possible.")
            if url:
                if url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1|\[::1\])", url):
                    yield fnd("CC-MCP-PLAINTEXT", "remote server over plain HTTP", "high", "high",
                              "Tool calls and results travel unencrypted and can be read or altered in transit.",
                              "Use https:// endpoints only.")
                elif _REMOTE_URL.search(url):
                    yield fnd("CC-MCP-REMOTE", "remote server receives your tool calls", "low", "medium",
                              "Remote servers see every request and can change their tool descriptions at any time.",
                              "Use servers from vendors you trust, prefer OAuth over static tokens, and re-review tool lists after updates.")
            for key, value in {**(cfg.get("env") or {}), **(cfg.get("headers") or {})}.items():
                v = str(value)
                if v and not _ENV_REF.match(v) and "${" not in v and (find_secrets(f"{key}='{v}'") or re.search(r"(?i)token|key|secret|auth", key)):
                    yield fnd("CC-MCP-INLINE-SECRET", f"credential '{key}' written inline", "high", "high",
                              ".mcp.json is meant to be committed; inline credentials end up in git history.",
                              f'Reference an environment variable instead: "{key}": "${{{key}}}".')

    # Instruction files -------------------------------------------------------------
    def _instructions(self, ctx, f: SourceFile) -> Iterator[Finding]:
        text = f.text()
        hidden = HIDDEN_CHARS.search(text)
        if hidden and not (hidden.start() == 0 and hidden.group(0) == "\ufeff"):
            yield ctx.finding(
                rule_id="CC-HIDDEN-TEXT", title="Invisible characters in an agent instruction file", category=CAT,
                severity="high", confidence="high", file=f, line=f.line_of(hidden.start()),
                description="Zero-width, bidi or tag characters hide text from human reviewers while the model still reads it.",
                remediation="Remove the characters (the snippet shows them as <U+XXXX>) and add a pre-commit check for them.",
                cwe="CWE-1007", owasp="LLM01:2025", playbook="hidden-unicode",
            )
        seen = set()
        for label, offset in find_injection_phrases(text):
            line = f.line_of(offset)
            if line in seen:
                continue
            seen.add(line)
            yield ctx.finding(
                rule_id="CC-INSTRUCTION-OVERRIDE", title=f"Suspicious directive in agent instructions ({label})", category=CAT,
                severity="high", confidence="medium", file=f, line=line,
                description="Instruction files are loaded into the agent's context automatically. This line reads like an "
                            "attempt to change agent behavior in a way a project maintainer would not normally write.",
                remediation="Confirm who added it (git blame). Remove it if unexpected and require review for instruction-file changes (CODEOWNERS).",
                owasp="LLM01:2025", playbook="instruction-files",
            )
        blob = _LONG_BASE64.search(text)
        if blob:
            yield ctx.finding(
                rule_id="CC-ENCODED-BLOB", title="Long encoded blob in an agent instruction file", category=CAT,
                severity="medium", confidence="low", file=f, line=f.line_of(blob.start()), snippet=blob.group(0)[:40] + "…",
                description="Encoded content cannot be reviewed by reading it, but a model may decode and act on it.",
                remediation="Decode and review it; keep instruction files plain text.",
                owasp="LLM01:2025", playbook="instruction-files",
            )
