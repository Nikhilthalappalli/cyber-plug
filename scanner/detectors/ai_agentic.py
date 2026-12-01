"""AI / agentic detector (primary focus).

Python is analysed with the AST: tool discovery, model-output taint tracking and
system-prompt construction. Other languages use the ai_agentic.yml rule pack.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from dataclasses import dataclass, field

from ..findings import Finding
from ..fs import CODE_LANGUAGES, SourceFile
from ..patterns import HIDDEN_CHARS, find_injection_phrases, find_secrets
from ..rules import load_pack, run_rules
from .base import Detector, ScanContext
from .claude_config import _is_instruction_file
from .sast import _built_string, _dotted, _is_literal, _kw

CAT = "ai_agentic"

_TOOL_DECORATORS = {"tool", "function_tool", "kernel_function", "register_tool", "tool_plain", "ai_function"}
_LLM_CALL_SUFFIXES = (
    "messages.create", "messages.stream", "completions.create", "responses.create", "generate_content",
    "invoke", "ainvoke", "predict", "apredict", "kickoff", "complete", "acomplete", "chat", "achat",
    "generate", "run_sync", "initiate_chat",
)
_NOT_LLM_RECEIVERS = {"subprocess", "os", "asyncio", "requests", "httpx", "loop", "pool", "executor", "app", "uvicorn"}
_EXEC_SINKS = {"eval", "exec", "os.system", "os.popen", "compile"}
_SQL_SINKS = {"execute", "executemany", "executescript", "raw"}
_NET_SINKS_PREFIX = ("requests.", "httpx.", "urllib.request.urlopen", "aiohttp.")
_FILE_SINKS = {"open", "Path", "pathlib.Path", "os.remove", "os.unlink", "shutil.rmtree", "shutil.copy", "shutil.move"}
_MEMORY_SINKS = {"add_texts", "add_documents", "upsert", "save_context", "add_memory", "add_messages", "persist_memory"}
_VALIDATION_HINTS = re.compile(r"(resolve\(\)|is_relative_to|realpath|abspath|startswith|ALLOWED|allowlist|whitelist|validate|is_safe|sanitize|urlparse|ipaddress|parametri[sz]e)", re.I)
_DESTRUCTIVE = {"delete", "remove", "drop", "destroy", "truncate", "purge", "wipe", "rm", "transfer", "pay", "payment",
                "refund", "charge", "send", "email", "publish", "deploy", "merge", "push", "shutdown", "terminate",
                "kill", "revoke", "grant", "withdraw", "wire", "purchase", "buy", "sell", "unsubscribe", "cancel"}
_APPROVAL_HINTS = re.compile(r"(confirm|approv|human|interrupt|ask_user|consent|elicit|dry_run|requires_approval|needsApproval|destructiveHint)", re.I)
_SYSTEM_NAMES = re.compile(r"(?i)^(system(_prompt|_message|_msg|_instructions?)?|instructions?|sys_prompt|preamble)$")


@dataclass
class ToolDef:
    name: str
    file: SourceFile
    line: int
    description: str
    params: list[str]
    node: ast.FunctionDef | ast.AsyncFunctionDef | None = None
    mcp: bool = False
    extra_source: str = field(default="", repr=False)

    def fingerprint(self) -> str:
        raw = json.dumps([self.name, self.description, self.params], sort_keys=True)
        return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _decorator_name(dec: ast.AST) -> str:
    return _dotted(dec.func if isinstance(dec, ast.Call) else dec)


def _is_llm_call(call: ast.Call) -> bool:
    name = _dotted(call.func)
    if not name or name.split(".")[0] in _NOT_LLM_RECEIVERS:
        return False
    return name.endswith(_LLM_CALL_SUFFIXES)


def _names_in(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _targets(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        return [n for e in node.elts for n in _targets(e)]
    return []


class _FunctionTaint(ast.NodeVisitor):
    """Intra-function tracking of values that came from a model call."""

    def __init__(self, det: "AIAgenticDetector", ctx: ScanContext, f: SourceFile, fn: ast.AST):
        self.det, self.ctx, self.f, self.fn = det, ctx, f, fn
        self.tainted: set[str] = set()
        self.out: list[Finding] = []

    def _expr_tainted(self, node: ast.AST | None) -> bool:
        if node is None:
            return False
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call) and _is_llm_call(sub):
                return True
        return bool(_names_in(node) & self.tainted)

    def visit_Assign(self, node: ast.Assign) -> None:
        if self._expr_tainted(node.value):
            for t in node.targets:
                self.tainted.update(_targets(t))
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None and self._expr_tainted(node.value):
            self.tainted.update(_targets(node.target))
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        if self._expr_tainted(node.iter):
            self.tainted.update(_targets(node.target))
        self.generic_visit(node)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            if item.optional_vars is not None and self._expr_tainted(item.context_expr):
                self.tainted.update(_targets(item.optional_vars))
        self.generic_visit(node)

    visit_AsyncWith = visit_With  # type: ignore[assignment]
    visit_AsyncFor = visit_For  # type: ignore[assignment]

    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted(node.func)
        short = name.rsplit(".", 1)[-1] if name else ""
        args = list(node.args) + [k.value for k in node.keywords]
        tainted_arg = next((a for a in args if self._expr_tainted(a) and not (isinstance(a, ast.Call) and _is_llm_call(a))), None)
        if tainted_arg is not None:
            if name in _EXEC_SINKS or name.startswith("subprocess."):
                self.out.append(self.det.out_sink(self.ctx, self.f, node, "code/command execution", "critical",
                                                  "CWE-94", "Run generated code only inside an isolated sandbox, or map model output to an allowlist of predefined actions."))
            elif short in _SQL_SINKS:
                self.out.append(self.det.out_sink(self.ctx, self.f, node, "a SQL query", "high", "CWE-89",
                                                  "Have the model choose parameters, not SQL; bind them as query parameters under a read-only role."))
            elif name.startswith(_NET_SINKS_PREFIX):
                self.out.append(self.det.out_sink(self.ctx, self.f, node, "an outbound HTTP request", "high", "CWE-918",
                                                  "Allowlist destination hosts and never place conversation data in model-chosen URLs."))
            elif name in _FILE_SINKS:
                self.out.append(self.det.out_sink(self.ctx, self.f, node, "a filesystem path", "high", "CWE-22",
                                                  "Resolve the path and require it to stay inside an allowed base directory."))
            elif short in _MEMORY_SINKS:
                self.out.append(self.ctx.finding(
                    rule_id="AI-MEMORY-WRITE", title="Model output stored in long-term memory without validation",
                    category=CAT, severity="medium", confidence="low", file=self.f, line=node.lineno,
                    description="Content influenced by untrusted input is persisted and will be retrieved into future "
                                "conversations, so one manipulated exchange can affect many later ones.",
                    remediation="Record provenance with each memory, validate/summarize before storing, and keep "
                                "untrusted-origin memories out of the instruction channel.",
                    cwe="CWE-20", owasp="LLM04:2025", playbook="memory-poisoning",
                ))
        self.generic_visit(node)


class AIAgenticDetector(Detector):
    name = "AI / agentic"
    category = CAT
    summary = ("Agent tools, model-output handling, system-prompt construction, MCP servers, "
               "agent frameworks, model loading and hidden-text checks.")

    def applies(self, ctx):
        p = ctx.profile
        if p.ai_frameworks or p.llm_files:
            return True, "AI stack: " + ", ".join(sorted(p.ai_frameworks) or ["LLM API usage"])
        return True, "no AI framework detected; running hidden-text and generic agent checks only"

    def run(self, ctx: ScanContext) -> list[Finding]:
        out = run_rules(ctx, load_pack("ai_agentic"))
        tools: list[ToolDef] = []
        for f in ctx.by_language("python"):
            if not ctx.is_llm_file(f):
                continue
            try:
                tree = ast.parse(f.text(), filename=f.rel)
            except (SyntaxError, ValueError):
                continue
            tools += self._python_tools(f, tree)
            out += self._python_taint(ctx, f, tree)
            out += self._python_system_prompts(ctx, f, tree)
        for f in ctx.by_language("javascript", "typescript"):
            if ctx.is_llm_file(f):
                tools += self._js_tools(f)
        for t in tools:
            out += self._check_tool(ctx, t)
        out += self._tool_drift(ctx, tools)
        out += self._hidden_text(ctx)
        return out

    # --- helpers shared with the taint visitor ----------------------------------
    def out_sink(self, ctx, f, node, sink, sev, cwe, fix) -> Finding:
        return ctx.finding(
            rule_id="AI-OUTPUT-TO-SINK", title=f"Model output flows into {sink}", category=CAT, severity=sev,
            confidence="medium", file=f, line=node.lineno,
            description="Text produced by the model is used without validation. Model output can be steered by any "
                        "untrusted content in its context, so treat it like user input.",
            remediation=fix, cwe=cwe, owasp="LLM05:2025", playbook="model-output-handling",
        )

    # --- tool discovery -----------------------------------------------------------
    def _python_tools(self, f: SourceFile, tree: ast.AST) -> list[ToolDef]:
        tools = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in node.decorator_list:
                    dname = _decorator_name(dec)
                    if dname.rsplit(".", 1)[-1] not in _TOOL_DECORATORS:
                        continue
                    desc = ast.get_docstring(node) or ""
                    tool_name = node.name
                    if isinstance(dec, ast.Call):
                        d = _kw(dec, "description")
                        if isinstance(d, ast.Constant) and isinstance(d.value, str):
                            desc = d.value
                        n = _kw(dec, "name") or (dec.args[0] if dec.args else None)
                        if isinstance(n, ast.Constant) and isinstance(n.value, str):
                            tool_name = n.value
                    params = [a.arg for a in node.args.args + node.args.kwonlyargs if a.arg not in {"self", "ctx", "context"}]
                    tools.append(ToolDef(tool_name, f, node.lineno, desc, params, node,
                                         mcp="mcp" in dname or "server" in dname.split(".")[0]))
                    break
            elif isinstance(node, ast.ClassDef) and any(_dotted(b).endswith(("BaseTool", "StructuredTool")) for b in node.bases):
                desc = ""
                tname = node.name
                for stmt in node.body:
                    if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                        tgt = stmt.targets[0] if isinstance(stmt, ast.Assign) else stmt.target
                        val = stmt.value
                        if isinstance(tgt, ast.Name) and isinstance(val, ast.Constant) and isinstance(val.value, str):
                            if tgt.id == "description":
                                desc = val.value
                            elif tgt.id == "name":
                                tname = val.value
                run = next((s for s in node.body if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)) and s.name in {"_run", "_arun"}), None)
                params = [a.arg for a in run.args.args if a.arg != "self"] if run else []
                tools.append(ToolDef(tname, f, node.lineno, desc, params, run))
        return tools

    _JS_TOOL = re.compile(r"""\.(?:tool|registerTool)\(\s*["'`]([\w.\-]+)["'`]\s*,\s*(?:\{\s*(?:title\s*:\s*["'`][^"'`]*["'`]\s*,\s*)?description\s*:\s*)?(["'`])((?:(?!\2).){0,2000})\2""", re.S)
    _JS_TOOL_OBJ = re.compile(r"""\bname\s*:\s*["'`]([\w.\-]+)["'`]\s*,\s*description\s*:\s*(["'`])((?:(?!\2).){0,2000})\2""", re.S)

    def _js_tools(self, f: SourceFile) -> list[ToolDef]:
        text = f.text()
        tools = []
        for rx, mcp in ((self._JS_TOOL, True), (self._JS_TOOL_OBJ, False)):
            for m in rx.finditer(text):
                end = text.find("\n})", m.end())
                body = text[m.end(): end if end != -1 else m.end() + 3000]
                tools.append(ToolDef(m.group(1), f, f.line_of(m.start()), m.group(3), [], None, mcp=mcp, extra_source=body))
        return tools

    # --- per-tool checks -------------------------------------------------------------
    def _check_tool(self, ctx, t: ToolDef) -> list[Finding]:
        out = []
        source = (ast.get_source_segment(t.file.text(), t.node) or "") if t.node is not None else t.extra_source

        def fnd(rule_id, title, sev, conf, desc, fix, cwe, owasp, playbook, line=None):
            return ctx.finding(rule_id=rule_id, title=f"Tool '{t.name}': {title}", category=CAT, severity=sev,
                               confidence=conf, file=t.file, line=line or t.line, description=desc,
                               remediation=fix, cwe=cwe, owasp=owasp, playbook=playbook)

        # 1. Instruction-like text inside the tool description (tool poisoning).
        labels = sorted({label for label, _ in find_injection_phrases(t.description)})
        if labels or HIDDEN_CHARS.search(t.description):
            out.append(fnd("AI-TOOL-DESC-DIRECTIVE", "description contains directives aimed at the model", "critical", "medium",
                           "Tool descriptions are injected into the model's context verbatim. This one contains "
                           + (", ".join(labels) if labels else "invisible characters")
                           + ", which can make the agent take actions the user never asked for.",
                           "Descriptions should only state what the tool does and its arguments. Remove the directive and review "
                           "where the description came from.", "CWE-1427", "LLM01:2025", "tool-poisoning"))

        if t.node is not None:
            calls = [n for n in ast.walk(t.node) if isinstance(n, ast.Call)]
            # 2. Tool body executes commands / code.
            for c in calls:
                name = _dotted(c.func)
                if name in _EXEC_SINKS or name.startswith("subprocess.") or name in {"os.system", "os.popen"}:
                    first = c.args[0] if c.args else None
                    shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in c.keywords)
                    if _is_literal(first) and not shell and name not in {"eval", "exec"}:
                        continue
                    out.append(fnd("AI-TOOL-EXEC", f"runs {name} with model-controlled input",
                                   "critical" if shell or name in {"eval", "exec", "os.system", "os.popen"} else "high", "high",
                                   "The model chooses this tool's arguments, and its context may include untrusted text, "
                                   "so this is effectively remote code execution for anyone who can influence the context.",
                                   "Replace with a fixed set of allowed operations (no shell), validate every argument against "
                                   "an allowlist, and run the tool in a sandbox.", "CWE-78", "LLM06:2025", "dangerous-tools", c.lineno))
                    break
            # 3. Tool parameters flow straight into file/network/SQL sinks.
            if t.params and not _VALIDATION_HINTS.search(source):
                for c in calls:
                    name = _dotted(c.func)
                    short = name.rsplit(".", 1)[-1] if name else ""
                    kind = ("a file path" if name in _FILE_SINKS else
                            "an outbound request" if name.startswith(_NET_SINKS_PREFIX) else
                            "a SQL statement" if short in _SQL_SINKS else None)
                    if not kind:
                        continue
                    used = set().union(*(_names_in(a) for a in list(c.args) + [k.value for k in c.keywords])) if (c.args or c.keywords) else set()
                    hit = used & set(t.params)
                    if hit:
                        out.append(fnd("AI-TOOL-UNVALIDATED-ARG", f"argument '{sorted(hit)[0]}' used as {kind} without validation",
                                       "high" if kind != "a file path" else "medium", "medium",
                                       "Tool arguments are written by the model, so they can be shaped by injected content "
                                       "(paths outside the workspace, internal URLs, extra SQL clauses).",
                                       "Validate arguments with a strict schema: confine paths to a base directory, allowlist hosts, "
                                       "and use parameterized queries.", "CWE-20", "LLM06:2025", "tool-validation", c.lineno))
                        break

        # 4. Destructive action without a human approval step.
        words = set(re.split(r"[_\-.\s]+", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", t.name).lower()))
        risky = words & _DESTRUCTIVE
        file_text = t.file.text()
        if risky and not _APPROVAL_HINTS.search(source) and not re.search(r"interrupt_before|HumanApprovalCallbackHandler|destructiveHint|needsApproval", file_text):
            out.append(fnd("AI-TOOL-NO-APPROVAL", f"'{sorted(risky)[0]}' action has no human approval step",
                           "high", "low" if t.mcp else "medium",
                           "The agent can perform an irreversible or externally visible action on its own. A manipulated "
                           "context (email, web page, document) could trigger it.",
                           "Require explicit user confirmation for this tool (framework interrupt/approval hook, MCP elicitation "
                           "or a destructiveHint annotation so clients prompt), and add limits such as amount caps.",
                           "CWE-862", "LLM06:2025", "human-in-the-loop"))
        return out

    def _tool_drift(self, ctx, tools: list[ToolDef]) -> list[Finding]:
        current = {f"{t.file.rel}::{t.name}": t.fingerprint() for t in tools}
        previous = ctx.previous_state.get("tool_fingerprints") or {}
        ctx.state["tool_fingerprints"] = current
        out = []
        for t in tools:
            key = f"{t.file.rel}::{t.name}"
            if key in previous and previous[key] != current[key]:
                out.append(ctx.finding(
                    rule_id="AI-TOOL-CHANGED", title=f"Tool '{t.name}' definition changed since the last scan", category=CAT,
                    severity="medium", confidence="high", file=t.file, line=t.line,
                    description="The tool's name, description or parameters differ from the previously scanned version. "
                                "Silent changes to tool definitions after review are how approved tools turn malicious.",
                    remediation="Review the diff of this tool definition. For third-party MCP servers, pin versions and "
                                "re-approve after updates.", cwe="CWE-494", owasp="LLM03:2025", playbook="tool-poisoning",
                ))
        return out

    # --- model output taint -------------------------------------------------------
    def _python_taint(self, ctx, f: SourceFile, tree: ast.AST) -> list[Finding]:
        out = []
        for fn in ast.walk(tree):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
                v = _FunctionTaint(self, ctx, f, fn)
                body = fn.body
                for stmt in body:
                    if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        v.visit(stmt)
                out += v.out
        return out

    # --- system prompt construction ---------------------------------------------------
    def _python_system_prompts(self, ctx, f: SourceFile, tree: ast.AST) -> list[Finding]:
        out = []
        tainted_names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and any(isinstance(s, ast.Call) and _is_llm_call(s) for s in ast.walk(node.value)):
                for t in node.targets:
                    tainted_names.update(_targets(t))

        def check(value: ast.AST, line: int, where: str):
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                if find_secrets(value.value):
                    out.append(ctx.finding(
                        rule_id="AI-PROMPT-SECRET", title=f"Credential embedded in {where}", category=CAT, severity="high",
                        confidence="high", file=f, line=line,
                        description="System prompts are routinely extracted by users; anything secret in them should be considered public.",
                        remediation="Keep credentials in code/config the model cannot see; give the model capabilities via tools instead.",
                        cwe="CWE-798", owasp="LLM07:2025", playbook="secrets",
                    ))
                return
            if not _built_string(value):
                return
            from_model = bool(_names_in(value) & tainted_names)
            out.append(ctx.finding(
                rule_id="AI-AGENT-OUTPUT-AS-INSTRUCTIONS" if from_model else "AI-SYSTEM-PROMPT-DYNAMIC",
                title=("Another model's output is placed in the instruction channel" if from_model
                       else f"Runtime data interpolated into {where}"),
                category=CAT, severity="high" if from_model else "medium", confidence="medium", file=f, line=line,
                description=("Output from a model or sub-agent is treated as trusted instructions. If that agent read "
                             "untrusted content, it can now steer this one." if from_model else
                             "The system prompt is the highest-trust channel. Interpolating user input, retrieved documents or "
                             "tool results into it lets that data compete with your instructions."),
                remediation="Keep the system prompt static. Pass dynamic or untrusted content in a user/tool message, wrapped "
                            "in clear delimiters and labelled as data.",
                cwe="CWE-1427", owasp="LLM01:2025",
                playbook="multi-agent-trust" if from_model else "prompt-injection",
            ))

        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name) and _SYSTEM_NAMES.match(t.id):
                        check(node.value, node.lineno, f"system prompt '{t.id}'")
            elif isinstance(node, ast.Call):
                if _is_llm_call(node) or _dotted(node.func).endswith(("Agent", "ChatPromptTemplate.from_messages", "SystemMessage")):
                    for k in node.keywords:
                        if k.arg in {"system", "instructions", "system_prompt", "system_message", "backstory"}:
                            check(k.value, node.lineno, f"'{k.arg}' argument")
                    if _dotted(node.func).endswith("SystemMessage") and node.args:
                        check(node.args[0], node.lineno, "SystemMessage")
            elif isinstance(node, ast.Dict):
                keys = {k.value: v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)}
                role = keys.get("role")
                if isinstance(role, ast.Constant) and role.value in {"system", "developer"} and "content" in keys:
                    check(keys["content"], node.lineno, f"'{role.value}' message")
        return out

    # --- invisible characters in code and prompt files ---------------------------------
    def _hidden_text(self, ctx) -> list[Finding]:
        out = []
        for f in ctx.files:
            if _is_instruction_file(f) or f.minified:
                continue  # instruction files are reported by the Claude config detector
            if f.language not in CODE_LANGUAGES and f.language not in {"prompt", "template", "markdown", "text", "json", "yaml"}:
                continue
            text = f.text()
            m = next((m for m in HIDDEN_CHARS.finditer(text) if not (m.start() == 0 and m.group(0) == "\ufeff")), None)
            if not m:
                continue
            in_code = f.language in CODE_LANGUAGES
            out.append(ctx.finding(
                rule_id="AI-HIDDEN-TEXT", title="Invisible or bidirectional characters in " + ("source code" if in_code else "a text/prompt file"),
                category=CAT, severity="high" if in_code or f.language in {"prompt", "template"} else "medium",
                confidence="high", file=f, line=f.line_of(m.start()),
                description="These characters are invisible in editors and code review but are read by compilers and models. "
                            "They can hide instructions in prompts or make code behave differently than it looks.",
                remediation="Remove them (shown as <U+XXXX> in the snippet) and add a CI/pre-commit check that rejects them.",
                cwe="CWE-1007", owasp="LLM01:2025", playbook="hidden-unicode",
            ))
        return out
