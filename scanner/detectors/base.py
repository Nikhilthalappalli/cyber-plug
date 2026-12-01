"""Detector interface and the per-scan context every detector receives."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from ..findings import Finding
from ..fs import SourceFile
from ..sanitize import sanitize_snippet
from ..stacks import StackProfile, uses_llm


@dataclass
class ScanOptions:
    network: bool = True
    categories: set[str] | None = None  # None = all


@dataclass
class ScanContext:
    root: Path
    files: list[SourceFile]
    profile: StackProfile
    options: ScanOptions
    previous_state: dict = field(default_factory=dict)
    state: dict = field(default_factory=dict)  # persisted for the next scan (e.g. tool hashes)
    notes: list[str] = field(default_factory=list)
    _llm_cache: dict[str, bool] = field(default_factory=dict)

    def by_language(self, *languages: str) -> list[SourceFile]:
        langs = set(languages)
        return [f for f in self.files if f.language in langs]

    def named(self, *names: str) -> list[SourceFile]:
        wanted = set(names)
        return [f for f in self.files if f.name in wanted]

    def is_llm_file(self, f: SourceFile) -> bool:
        if f.rel not in self._llm_cache:
            self._llm_cache[f.rel] = f.rel in set(self.profile.llm_files) or uses_llm(f.text())
        return self._llm_cache[f.rel]

    def finding(self, *, rule_id: str, title: str, category: str, severity: str, confidence: str,
                file: SourceFile | str | None, line: int, description: str, snippet: str | None = None,
                cwe: str | None = None, owasp: str | None = None, remediation: str = "",
                playbook: str | None = None, **extra) -> Finding:
        """Build a Finding; the snippet defaults to the offending line and is always sanitized."""
        if isinstance(file, SourceFile):
            rel = file.rel
            if snippet is None and line:
                snippet = file.line_text(line).strip()
        else:
            rel = file or ""
        return Finding(
            rule_id=rule_id, title=title, category=category, severity=severity, confidence=confidence,
            file=rel, line=line, description=description, snippet=sanitize_snippet(snippet or ""),
            cwe=cwe, owasp=owasp, remediation=remediation, playbook=playbook, extra=extra,
        )


class Detector(ABC):
    name: str = ""
    category: str = ""
    summary: str = ""

    def applies(self, ctx: ScanContext) -> tuple[bool, str]:
        """Whether this detector's strategy fits the fingerprinted stack, and why."""
        return True, "always runs"

    @abstractmethod
    def run(self, ctx: ScanContext) -> Iterable[Finding]:
        ...
