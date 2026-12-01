"""Application-code checks: secrets in any text file, AST-confirmed Python rules,
and YAML regex rules for JS/TS, Go, Java, PHP, Ruby."""

from __future__ import annotations

import ast

from ..findings import Finding
from ..fs import CODE_LANGUAGES, SourceFile
from ..patterns import find_secrets
from ..rules import load_pack, run_rules
from .base import Detector, ScanContext

_SECRET_SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock",
                      "Pipfile.lock", "Cargo.lock", "go.sum", "composer.lock", "Gemfile.lock"}
_SQL_START = ("select ", "insert ", "update ", "delete ", "with ", "replace ", "merge ")


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _is_literal(node: ast.AST | None) -> bool:
    if node is None:
        return True
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple)):
        return all(_is_literal(e) for e in node.elts)
    return False


def _kw(call: ast.Call, name: str) -> ast.AST | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _is_true(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _built_string(node: ast.AST) -> bool:
    """f-string with placeholders, concatenation, % formatting or .format()."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def _sqlish(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            if sub.value.lstrip().lower().startswith(_SQL_START):
                return True
    return False


class _PyVisitor(ast.NodeVisitor):
    def __init__(self, ctx: ScanContext, f: SourceFile):
        self.ctx, self.f, self.out = ctx, f, []

    def add(self, node, rule_id, title, sev, conf, desc, fix, cwe, playbook):
        self.out.append(self.ctx.finding(
            rule_id=rule_id, title=title, category="sast", severity=sev, confidence=conf, file=self.f,
            line=getattr(node, "lineno", 0), description=desc, remediation=fix, cwe=cwe, playbook=playbook,
        ))

    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted(node.func)
        short = name.rsplit(".", 1)[-1]
        first = node.args[0] if node.args else None

        if name.startswith("subprocess.") and _is_true(_kw(node, "shell")) and not _is_literal(first):
            self.add(node, "SAST-PY-SHELL", "Shell command built from variables", "high", "high",
                     "shell=True with a non-constant command lets special characters in data run extra commands.",
                     "Pass an argument list without shell=True (subprocess.run([prog, arg], check=True)).",
                     "CWE-78", "command-injection")
        elif name in {"os.system", "os.popen"} and not _is_literal(first):
            self.add(node, "SAST-PY-SHELL", f"{name} with a non-constant command", "high", "high",
                     "The command string is interpreted by a shell.", "Use subprocess.run with an argument list.",
                     "CWE-78", "command-injection")
        elif name in {"eval", "exec"} and not _is_literal(first):
            self.add(node, "SAST-PY-EVAL", f"{name}() on non-constant input", "high", "medium",
                     "Evaluated strings run with the application's privileges.",
                     "Use ast.literal_eval, json.loads, or an explicit dispatch table.", "CWE-95", "command-injection")
        elif name in {"pickle.load", "pickle.loads", "cPickle.loads", "dill.loads", "marshal.loads", "shelve.open"}:
            self.add(node, "SAST-PY-PICKLE", f"{name} deserializes executable data", "high", "medium",
                     "Pickle-family formats can run code while loading; never load them from untrusted sources.",
                     "Use JSON (with schema validation) or sign and verify the data before loading.", "CWE-502", "deserialization")
        elif name == "yaml.load" and not any(
                isinstance(v, (ast.Name, ast.Attribute)) and "Safe" in _dotted(v)
                for v in [_kw(node, "Loader"), *(node.args[1:2])] if v is not None):
            self.add(node, "SAST-PY-YAML", "yaml.load without a safe loader", "high", "high",
                     "The default/full loader can construct arbitrary Python objects.",
                     "Use yaml.safe_load (or Loader=yaml.SafeLoader).", "CWE-502", "deserialization")
        elif short in {"execute", "executemany", "executescript", "raw", "text"} and first is not None \
                and _built_string(first) and _sqlish(first):
            self.add(node, "SAST-PY-SQL", "SQL query built by string formatting", "high", "high",
                     "Values formatted into SQL can change the query's meaning.",
                     "Use parameter placeholders: cursor.execute('... WHERE id = %s', (user_id,)).", "CWE-89", "sql-injection")
        elif name in {"hashlib.md5", "hashlib.sha1"}:
            flag = _kw(node, "usedforsecurity")
            if flag is None or _is_true(flag):
                self.add(node, "SAST-PY-WEAK-HASH", f"{name} used", "low", "low",
                         "MD5/SHA-1 are broken for passwords, signatures and integrity checks.",
                         "Use hashlib.sha256 for integrity, or bcrypt/argon2 for passwords; pass usedforsecurity=False for non-security uses.",
                         "CWE-328", "weak-crypto-tls")

        # HTTP client calls can carry several independent problems.
        if name.split(".")[0] in {"requests", "httpx", "urllib"}:
            verify = _kw(node, "verify")
            if isinstance(verify, ast.Constant) and verify.value is False:
                self.add(node, "SAST-PY-TLS-OFF", "TLS verification disabled", "high", "high",
                         "verify=False accepts any certificate, allowing interception.",
                         "Keep verification on; point verify= at your CA bundle for private CAs.", "CWE-295", "weak-crypto-tls")
            if short in {"get", "post", "put", "request", "urlopen", "stream"} and first is not None and any(
                    _dotted(n).startswith(("request.args", "request.form", "request.json", "request.values", "request.data"))
                    for n in ast.walk(first) if isinstance(n, ast.Attribute)):
                self.add(node, "SAST-PY-SSRF", "Server request to a URL taken from the request", "high", "medium",
                         "Users can make the server call internal services or cloud metadata endpoints.",
                         "Allowlist destination hosts, block private address ranges, and disable redirects.", "CWE-918", "ssrf")
        self.generic_visit(node)


class SastDetector(Detector):
    name = "Application code (SAST)"
    category = "sast"
    summary = "Hardcoded secrets, injection, unsafe deserialization, SSRF, XSS and weak crypto, per language."

    def applies(self, ctx):
        langs = sorted(ctx.profile.languages)
        return True, ("languages: " + ", ".join(langs)) if langs else "secrets scan only (no source code found)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        out = self._secrets(ctx)
        for f in ctx.by_language("python"):
            try:
                tree = ast.parse(f.text(), filename=f.rel)
            except (SyntaxError, ValueError):
                continue
            v = _PyVisitor(ctx, f)
            v.visit(tree)
            out += v.out
        out += run_rules(ctx, load_pack("sast"))
        return out

    def _secrets(self, ctx) -> list[Finding]:
        out = []
        for f in ctx.files:
            if f.name in _SECRET_SKIP_NAMES or f.language == "dotenv" or f.minified:
                continue  # .env files are reported by the config detector
            hits = [(name, sev, f.line_of(offset)) for name, sev, offset in find_secrets(f.text())]
            specific_lines = {line for name, _, line in hits if not name.startswith("Hardcoded")}
            seen = set()
            for name, sev, line in hits:
                generic = name.startswith("Hardcoded")
                if (line, name) in seen or (generic and line in specific_lines):
                    continue  # a recognised token format already explains this line
                seen.add((line, name))
                in_code = f.language in CODE_LANGUAGES
                out.append(ctx.finding(
                    rule_id="SAST-SECRET", title=f"{name} in source", category="sast", severity=sev,
                    confidence="medium" if generic or not in_code else "high", file=f, line=line,
                    description="A credential is stored in the repository, where anyone with read access (and every AI tool "
                                "that reads the file) can see it.",
                    remediation="Remove it, rotate the credential, and load it from the environment or a secret manager.",
                    cwe="CWE-798", playbook="secrets",
                ))
        return out
