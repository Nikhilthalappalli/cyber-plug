"""Config & infrastructure: Dockerfiles, CI, committed env files, CORS/headers, IaC."""

from __future__ import annotations

import fnmatch
import re

from ..findings import Finding
from ..rules import load_pack, run_rules
from .base import Detector, ScanContext

_ENV_TEMPLATE = re.compile(r"(?i)\.(example|sample|template|dist|defaults?)$")
_ENV_VALUE = re.compile(r"^\s*(export\s+)?[A-Z_][A-Z0-9_]*\s*=\s*\S+", re.M)
# Event triggers through which anyone (not just collaborators) can supply text.
_PUBLIC_TRIGGERS = re.compile(r"(?m)^\s*(on:\s*\[?.*\b|-\s*|)(issue_comment|issues|pull_request_target|discussion|discussion_comment|pull_request_review_comment)\b")
_AI_ACTIONS = re.compile(r"(?i)uses:\s*[\w./-]*?(claude-code-action|claude-code-base-action|codex|openai|gemini-cli|copilot|aider|ai-agent|llm)[\w./-]*@")
_ACTOR_GATE = re.compile(r"(?i)(author_association|github\.actor\s*==|contains\(\s*fromJSON|allowed_(non_write_)?users|permissions-check|trusted)")


class ConfigInfraDetector(Detector):
    name = "Config & infrastructure"
    category = "config_infra"
    summary = "Dockerfile/compose, CI workflows, committed env files, CORS & debug settings, Terraform/Kubernetes."

    def applies(self, ctx):
        bits = sorted(ctx.profile.infra | ctx.profile.frameworks)
        return True, ("checks for: " + ", ".join(bits)) if bits else "generic config checks"

    def run(self, ctx: ScanContext) -> list[Finding]:
        out = run_rules(ctx, load_pack("config_infra"))
        out += self._dockerfile_user(ctx)
        out += self._env_files(ctx)
        out += self._ai_agent_workflows(ctx)
        return out

    def _dockerfile_user(self, ctx) -> list[Finding]:
        out = []
        for f in ctx.by_language("dockerfile"):
            users = [(i, l) for i, l in enumerate(f.lines(), 1) if re.match(r"(?i)^\s*USER\s+", l)]
            last = users[-1] if users else None
            if last is None or re.match(r"(?i)^\s*USER\s+(root|0)(\s|:|$)", last[1]):
                out.append(ctx.finding(
                    rule_id="INF-DOCKER-ROOT", title="Container runs as root", category="config_infra",
                    severity="medium", confidence="high", file=f, line=last[0] if last else 1,
                    description="No non-root USER is set for the final stage, so a compromise of the app is root in the container.",
                    remediation="Create an unprivileged user and add USER <name> before CMD/ENTRYPOINT.",
                    cwe="CWE-250", playbook="docker-hardening",
                ))
        return out

    def _env_files(self, ctx) -> list[Finding]:
        ignore_lines = []
        for f in ctx.named(".gitignore"):
            ignore_lines += [l.strip() for l in f.lines() if l.strip() and not l.startswith("#")]
        out = []
        for f in ctx.by_language("dotenv"):
            if _ENV_TEMPLATE.search(f.name) or not _ENV_VALUE.search(f.text()):
                continue
            ignored = any(fnmatch.fnmatch(f.name, p.lstrip("/")) or fnmatch.fnmatch(f.rel, p.lstrip("/")) for p in ignore_lines)
            out.append(ctx.finding(
                rule_id="INF-ENV-FILE", title="Environment file with values in the project",
                category="config_infra", severity="low" if ignored else "high",
                confidence="medium" if ignored else "high", file=f, line=0, snippet=f"{f.name} (values not shown)",
                description=("The file is git-ignored but sits in the project tree, where agents and tools can read it."
                             if ignored else "The file holds configuration values and is not git-ignored, so secrets are likely committed."),
                remediation="Keep only a .env.example in git, add .env* to .gitignore, rotate any committed secrets, "
                            "and deny agent reads of .env files.",
                cwe="CWE-538", playbook="env-files",
            ))
        return out

    def _ai_agent_workflows(self, ctx) -> list[Finding]:
        """CI jobs where an AI agent acts on text that any outsider can write (issues, comments, fork PRs)."""
        out = []
        for f in ctx.files:
            if not f.under(".github/workflows") or f.language != "yaml":
                continue
            text = f.text()
            m = _AI_ACTIONS.search(text)
            if not m or not _PUBLIC_TRIGGERS.search(text) or _ACTOR_GATE.search(text):
                continue
            out.append(ctx.finding(
                rule_id="AI-CI-UNGATED-AGENT", title="AI agent in CI runs on public, untrusted input without an actor check",
                category="ai_agentic", severity="high", confidence="medium", file=f, line=f.line_of(m.start()),
                description="The workflow triggers on issues/comments/fork PRs and hands that text to an AI agent with repo "
                            "credentials, without restricting who can trigger it. Untrusted text can steer the agent.",
                remediation="Gate on author_association (OWNER/MEMBER/COLLABORATOR), give the job read-only permissions, "
                            "restrict the agent's allowed tools, and keep secrets out of reach of that job.",
                cwe="CWE-863", owasp="LLM01:2025", playbook="ci-hardening",
            ))
        return out
