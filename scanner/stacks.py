"""Stack fingerprinting: decides which rule packs, detectors and probes apply."""

from __future__ import annotations

import json
import re
import tomllib
from collections import Counter
from dataclasses import dataclass, field

from .fs import CODE_LANGUAGES, SourceFile

# dependency / import name -> framework label
WEB_FRAMEWORKS = {
    "express": "Express", "fastify": "Fastify", "koa": "Koa", "hono": "Hono", "next": "Next.js",
    "nuxt": "Nuxt", "react": "React", "vue": "Vue", "svelte": "Svelte", "@nestjs/core": "NestJS",
    "flask": "Flask", "django": "Django", "fastapi": "FastAPI", "starlette": "Starlette",
    "streamlit": "Streamlit", "gradio": "Gradio", "rails": "Rails", "sinatra": "Sinatra",
    "laravel/framework": "Laravel", "github.com/gin-gonic/gin": "Gin",
    "github.com/labstack/echo": "Echo", "spring-boot-starter-web": "Spring Boot",
}

AI_FRAMEWORKS = {
    "anthropic": "Anthropic SDK", "@anthropic-ai/sdk": "Anthropic SDK",
    "claude-agent-sdk": "Claude Agent SDK", "@anthropic-ai/claude-agent-sdk": "Claude Agent SDK",
    "openai": "OpenAI SDK", "openai-agents": "OpenAI Agents SDK", "@openai/agents": "OpenAI Agents SDK",
    "langchain": "LangChain", "langchain-core": "LangChain", "langchain-community": "LangChain",
    "langchain-openai": "LangChain", "langchain-anthropic": "LangChain", "@langchain/core": "LangChain",
    "langchain_core": "LangChain", "langchain_community": "LangChain",
    "langgraph": "LangGraph", "@langchain/langgraph": "LangGraph",
    "llama-index": "LlamaIndex", "llama_index": "LlamaIndex", "llamaindex": "LlamaIndex",
    "crewai": "CrewAI", "autogen": "AutoGen", "pyautogen": "AutoGen", "autogen-agentchat": "AutoGen",
    "autogen_agentchat": "AutoGen", "smolagents": "smolagents", "semantic-kernel": "Semantic Kernel",
    "semantic_kernel": "Semantic Kernel", "haystack-ai": "Haystack", "haystack": "Haystack",
    "dspy": "DSPy", "dspy-ai": "DSPy", "ai": "Vercel AI SDK", "@ai-sdk/openai": "Vercel AI SDK",
    "@ai-sdk/anthropic": "Vercel AI SDK", "mcp": "MCP SDK", "fastmcp": "MCP SDK",
    "@modelcontextprotocol/sdk": "MCP SDK", "transformers": "Hugging Face Transformers",
    "torch": "PyTorch", "chromadb": "Vector store", "pinecone": "Vector store",
    "pinecone-client": "Vector store", "weaviate-client": "Vector store", "qdrant-client": "Vector store",
    "faiss-cpu": "Vector store", "@pinecone-database/pinecone": "Vector store", "litellm": "LiteLLM",
    "google-generativeai": "Gemini SDK", "google-genai": "Gemini SDK", "@google/genai": "Gemini SDK",
    "ollama": "Ollama", "mistralai": "Mistral SDK", "cohere": "Cohere SDK",
}

# Matches a file that talks to a model or defines agent tools.
LLM_CONTEXT = re.compile(
    r"""(?x)
    \b(?:import|from|require\s*\()\s*\(?\s*["']?
      (?:anthropic|openai|langchain\w*|@langchain/[\w-]+|langgraph|llama_index|crewai|autogen\w*|smolagents
        |semantic_kernel|haystack|dspy|litellm|mcp|fastmcp|claude_agent_sdk|ollama|mistralai|cohere
        |google\.genai|google\.generativeai|@anthropic-ai/[\w-]+|@modelcontextprotocol/sdk[\w/.-]*
        |@openai/agents|@ai-sdk/[\w-]+|ai|@google/genai|@pinecone-database/pinecone|chromadb)\b
  | \b(?:messages\.create|chat\.completions\.create|responses\.create|generateText|streamText|ChatOpenAI|ChatAnthropic
      |AgentExecutor|create_react_agent|initialize_agent|McpServer|FastMCP|MCPServer|tool_choice|input_schema)\b
    """
)

_PY_IMPORT = re.compile(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))", re.M)
_JS_IMPORT = re.compile(r"""(?:from\s+["']([^"']+)["']|require\(\s*["']([^"']+)["']\s*\))""")
_ROUTE_PY = re.compile(r"""@\w+\.(route|get|post|put|patch|delete|websocket)\(\s*["']([^"']+)["'](?:[^)]*methods\s*=\s*\[([^\]]*)\])?""")
_ROUTE_JS = re.compile(r"""\b(?:app|router|server|api)\.(get|post|put|patch|delete|all)\(\s*["'`]([^"'`]+)["'`]""")
_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)")

AGENT_RULE_FILES = {
    "CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md", ".cursorrules", ".windsurfrules",
    ".clinerules", "copilot-instructions.md",
}
MCP_CONFIG_FILES = {".mcp.json", "mcp.json", "claude_desktop_config.json"}


def uses_llm(text: str) -> bool:
    return bool(LLM_CONTEXT.search(text))


@dataclass
class StackProfile:
    languages: dict[str, int] = field(default_factory=dict)
    package_managers: set[str] = field(default_factory=set)
    frameworks: set[str] = field(default_factory=set)
    ai_frameworks: set[str] = field(default_factory=set)
    infra: set[str] = field(default_factory=set)
    agent_config: set[str] = field(default_factory=set)
    llm_files: list[str] = field(default_factory=list)
    routes: list[tuple[str, str, str]] = field(default_factory=list)  # (method, path, file)
    dependencies: dict[str, set[str]] = field(default_factory=dict)  # ecosystem -> direct dep names

    @property
    def has_ai(self) -> bool:
        return bool(self.ai_frameworks or self.llm_files or self.agent_config)

    def to_dict(self) -> dict:
        return {
            "languages": dict(sorted(self.languages.items(), key=lambda kv: -kv[1])),
            "package_managers": sorted(self.package_managers),
            "frameworks": sorted(self.frameworks),
            "ai_frameworks": sorted(self.ai_frameworks),
            "infra": sorted(self.infra),
            "agent_config": sorted(self.agent_config),
            "llm_files": len(self.llm_files),
            "routes": len(self.routes),
            "direct_dependencies": {k: len(v) for k, v in self.dependencies.items()},
        }


def _add_deps(profile: StackProfile, ecosystem: str, names) -> None:
    bucket = profile.dependencies.setdefault(ecosystem, set())
    for raw in names:
        name = raw.strip()
        if not name:
            continue
        bucket.add(name)
        key = name.lower()
        if key in WEB_FRAMEWORKS:
            profile.frameworks.add(WEB_FRAMEWORKS[key])
        if key in AI_FRAMEWORKS:
            profile.ai_frameworks.add(AI_FRAMEWORKS[key])
        elif key.startswith(("langchain-", "@langchain/")):
            profile.ai_frameworks.add("LangChain")
        elif key.startswith("llama-index-"):
            profile.ai_frameworks.add("LlamaIndex")


def _requirement_names(text: str) -> list[str]:
    names = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        m = _REQ_NAME.match(line)
        if m:
            names.append(m.group(1))
    return names


def _parse_manifest(profile: StackProfile, f: SourceFile) -> None:
    name = f.name
    try:
        if name == "package.json":
            profile.package_managers.add("npm")
            data = json.loads(f.text())
            deps = {}
            for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                deps.update(data.get(key) or {})
            _add_deps(profile, "npm", deps.keys())
        elif name.startswith("requirements") and name.endswith(".txt"):
            profile.package_managers.add("pip")
            _add_deps(profile, "PyPI", _requirement_names(f.text()))
        elif name == "pyproject.toml":
            data = tomllib.loads(f.text())
            project = data.get("project", {})
            deps = list(project.get("dependencies", []))
            for extra in (project.get("optional-dependencies") or {}).values():
                deps.extend(extra)
            poetry = data.get("tool", {}).get("poetry", {})
            deps.extend(k for k in (poetry.get("dependencies") or {}) if k.lower() != "python")
            if deps:
                profile.package_managers.add("poetry" if poetry else "pip")
                _add_deps(profile, "PyPI", _requirement_names("\n".join(deps)))
        elif name == "Pipfile":
            profile.package_managers.add("pipenv")
            data = tomllib.loads(f.text())
            _add_deps(profile, "PyPI", list(data.get("packages", {})) + list(data.get("dev-packages", {})))
        elif name == "go.mod":
            profile.package_managers.add("go modules")
            _add_deps(profile, "Go", re.findall(r"^\s*(?:require\s+)?([\w.\-]+\.[\w.\-]+/[\w./\-]+)\s+v", f.text(), re.M))
        elif name == "Cargo.toml":
            profile.package_managers.add("cargo")
            _add_deps(profile, "crates.io", tomllib.loads(f.text()).get("dependencies", {}).keys())
        elif name == "Gemfile":
            profile.package_managers.add("bundler")
            _add_deps(profile, "RubyGems", re.findall(r"""^\s*gem\s+["']([^"']+)["']""", f.text(), re.M))
        elif name == "composer.json":
            profile.package_managers.add("composer")
            data = json.loads(f.text())
            _add_deps(profile, "Packagist", list((data.get("require") or {}).keys()))
        elif name == "pom.xml":
            profile.package_managers.add("maven")
            _add_deps(profile, "Maven", re.findall(r"<artifactId>([^<]+)</artifactId>", f.text()))
        elif name.startswith("build.gradle"):
            profile.package_managers.add("gradle")
        elif name in {"yarn.lock"}:
            profile.package_managers.add("yarn")
        elif name in {"pnpm-lock.yaml"}:
            profile.package_managers.add("pnpm")
        elif name in {"uv.lock"}:
            profile.package_managers.add("uv")
    except (ValueError, tomllib.TOMLDecodeError, AttributeError, TypeError):
        pass  # malformed manifest: deps detector reports what it can


def _scan_imports(profile: StackProfile, f: SourceFile, text: str) -> None:
    if f.language == "python":
        for m in _PY_IMPORT.finditer(text):
            mod = (m.group(1) or m.group(2)).split(".")[0]
            if mod in AI_FRAMEWORKS:
                profile.ai_frameworks.add(AI_FRAMEWORKS[mod])
            if mod in WEB_FRAMEWORKS:
                profile.frameworks.add(WEB_FRAMEWORKS[mod])
    elif f.language in {"javascript", "typescript"}:
        for m in _JS_IMPORT.finditer(text):
            spec = m.group(1) or m.group(2)
            parts = spec.split("/")
            pkg = "/".join(parts[:2]) if spec.startswith("@") else parts[0]
            if pkg in AI_FRAMEWORKS:
                profile.ai_frameworks.add(AI_FRAMEWORKS[pkg])
            if pkg in WEB_FRAMEWORKS:
                profile.frameworks.add(WEB_FRAMEWORKS[pkg])


def _scan_routes(profile: StackProfile, f: SourceFile, text: str) -> None:
    if f.language == "python":
        for m in _ROUTE_PY.finditer(text):
            verb, path, methods = m.group(1), m.group(2), m.group(3)
            if verb == "route":
                found = re.findall(r"[A-Za-z]+", methods or "") or ["GET"]
                for meth in found:
                    profile.routes.append((meth.upper(), path, f.rel))
            else:
                profile.routes.append((verb.upper(), path, f.rel))
    elif f.language in {"javascript", "typescript"}:
        for m in _ROUTE_JS.finditer(text):
            profile.routes.append((m.group(1).upper(), m.group(2), f.rel))


def fingerprint(files: list[SourceFile]) -> StackProfile:
    profile = StackProfile()
    langs: Counter[str] = Counter()
    for f in files:
        name = f.name
        if f.language in CODE_LANGUAGES:
            langs[f.language] += 1

        _parse_manifest(profile, f)

        if f.language == "dockerfile":
            profile.infra.add("Docker")
        elif name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}:
            profile.infra.add("Docker Compose")
        elif f.under(".github/workflows") and f.language == "yaml":
            profile.infra.add("GitHub Actions")
        elif name == ".gitlab-ci.yml":
            profile.infra.add("GitLab CI")
        elif f.language == "terraform":
            profile.infra.add("Terraform")
        elif f.language == "yaml" and re.search(r"^apiVersion:.*\n(?:.*\n)*?kind:", f.text()[:4000], re.M):
            profile.infra.add("Kubernetes")

        if f.under(".claude") or name in {"CLAUDE.md", "CLAUDE.local.md"}:
            profile.agent_config.add("Claude Code")
        if name in MCP_CONFIG_FILES:
            profile.agent_config.add("MCP config")
        if name in AGENT_RULE_FILES or f.under(".cursor/rules"):
            profile.agent_config.add("Agent rules files")

        if f.language in CODE_LANGUAGES and not f.minified:
            text = f.text()
            _scan_imports(profile, f, text)
            _scan_routes(profile, f, text)
            if uses_llm(text):
                profile.llm_files.append(f.rel)

    profile.languages = dict(langs)
    return profile
