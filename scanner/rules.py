"""Data-driven regex rule packs (scanner/rules/*.yml).

Rule schema (YAML list items):
  id, title, category, severity, confidence, description, remediation   required
  pattern            regex; matched per line unless `multiline: true`
  languages          list of file languages ("js" = javascript+typescript, "*" = any text)
  paths              list of fnmatch globs on the posix path relative to the root
  llm_context        true -> only files that talk to a model / define agent tools
  exclude            regex; a matching line is not reported
  file_requires      regex the whole file must match
  file_excludes      regex the whole file must not match
  include_comments   true -> also match comment-only lines
  cwe, owasp, playbook   references
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from .findings import Finding
from .fs import SourceFile

RULES_DIR = Path(__file__).parent / "rules"
MAX_HITS_PER_RULE_PER_FILE = 20

_LANG_ALIASES = {"js": ("javascript", "typescript")}
_COMMENT_LINE = re.compile(r"^\s*(#|//|/\*|\*|--|<!--)")
_COMMENT_LANGS = {"python", "javascript", "typescript", "go", "java", "kotlin", "ruby", "php",
                  "rust", "csharp", "shell", "powershell", "yaml", "terraform", "dockerfile"}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    severity: str
    confidence: str
    description: str
    remediation: str
    pattern: re.Pattern
    languages: frozenset[str] | None
    paths: tuple[str, ...]
    llm_context: bool
    exclude: re.Pattern | None
    file_requires: re.Pattern | None
    file_excludes: re.Pattern | None
    multiline: bool
    include_comments: bool
    cwe: str | None
    owasp: str | None
    playbook: str | None

    def matches_file(self, f: SourceFile) -> bool:
        if self.languages is not None and f.language not in self.languages:
            return False
        if self.paths and not any(f.matches(p) or fnmatch.fnmatch(f.name, p) for p in self.paths):
            return False
        return True


def _compile(value: str | None, flags: int = 0) -> re.Pattern | None:
    return re.compile(value, flags) if value else None


def _languages(raw) -> frozenset[str] | None:
    if not raw or raw == "*" or raw == ["*"]:
        return None
    out: set[str] = set()
    for lang in raw:
        out.update(_LANG_ALIASES.get(lang, (lang,)))
    return frozenset(out)


def parse_rule(d: dict) -> Rule:
    multiline = bool(d.get("multiline", False))
    return Rule(
        id=d["id"], title=d["title"], category=d["category"], severity=d["severity"],
        confidence=d.get("confidence", "medium"), description=d["description"].strip(),
        remediation=d.get("remediation", "").strip(),
        pattern=re.compile(d["pattern"], re.M if multiline else 0),
        languages=_languages(d.get("languages")), paths=tuple(d.get("paths") or ()),
        llm_context=bool(d.get("llm_context", False)), exclude=_compile(d.get("exclude")),
        file_requires=_compile(d.get("file_requires"), re.M), file_excludes=_compile(d.get("file_excludes"), re.M),
        multiline=multiline, include_comments=bool(d.get("include_comments", False)),
        cwe=d.get("cwe"), owasp=d.get("owasp"), playbook=d.get("playbook"),
    )


@lru_cache(maxsize=None)
def load_pack(name: str) -> tuple[Rule, ...]:
    data = yaml.safe_load((RULES_DIR / f"{name}.yml").read_text(encoding="utf-8")) or []
    return tuple(parse_rule(d) for d in data)


def all_rules() -> dict[str, Rule]:
    return {r.id: r for p in sorted(RULES_DIR.glob("*.yml")) for r in load_pack(p.stem)}


def run_rules(ctx, rules: tuple[Rule, ...] | list[Rule], files: list[SourceFile] | None = None) -> list[Finding]:
    out: list[Finding] = []
    for f in files if files is not None else ctx.files:
        if f.minified:
            continue
        applicable = [r for r in rules if r.matches_file(f)]
        if not applicable:
            continue
        text = f.text()
        is_llm = None
        for rule in applicable:
            if rule.llm_context:
                if is_llm is None:
                    is_llm = ctx.is_llm_file(f)
                if not is_llm:
                    continue
            if rule.file_requires and not rule.file_requires.search(text):
                continue
            if rule.file_excludes and rule.file_excludes.search(text):
                continue
            out.extend(_apply(ctx, rule, f, text))
    return out


def _apply(ctx, rule: Rule, f: SourceFile, text: str) -> list[Finding]:
    hits: list[int] = []
    if rule.multiline:
        for m in rule.pattern.finditer(text):
            line = f.line_of(m.start())
            if rule.exclude and rule.exclude.search(f.line_text(line)):
                continue
            hits.append(line)
    else:
        skip_comments = not rule.include_comments and f.language in _COMMENT_LANGS
        for i, line in enumerate(f.lines(), 1):
            if skip_comments and _COMMENT_LINE.match(line):
                continue
            if rule.pattern.search(line) and not (rule.exclude and rule.exclude.search(line)):
                hits.append(i)
    seen: set[int] = set()
    findings = []
    for line in hits:
        if line in seen:
            continue
        seen.add(line)
        findings.append(ctx.finding(
            rule_id=rule.id, title=rule.title, category=rule.category, severity=rule.severity,
            confidence=rule.confidence, file=f, line=line, description=rule.description,
            cwe=rule.cwe, owasp=rule.owasp, remediation=rule.remediation, playbook=rule.playbook,
        ))
        if len(findings) >= MAX_HITS_PER_RULE_PER_FILE:
            break
    return findings
