"""Core finding types shared by every detector, the scorer, the MCP server and the dashboard."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def parse(cls, value: "str | Severity") -> "Severity":
        return value if isinstance(value, Severity) else cls(str(value).lower())


_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @classmethod
    def parse(cls, value: "str | Confidence") -> "Confidence":
        return value if isinstance(value, Confidence) else cls(str(value).lower())


# Display order: the project's focus areas come first.
CATEGORIES: dict[str, str] = {
    "ai_agentic": "AI / Agentic",
    "claude_config": "Claude Code Config",
    "sast": "Application Code",
    "deps": "Dependencies & Supply Chain",
    "config_infra": "Config & Infrastructure",
    "dynamic": "Dynamic Probes",
}


@dataclass
class Finding:
    rule_id: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    file: str  # posix path relative to the scan root ("" for project-level findings)
    line: int  # 1-based; 0 when not tied to a line
    description: str
    snippet: str = ""
    cwe: str | None = None
    owasp: str | None = None
    remediation: str = ""
    playbook: str | None = None
    extra: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.severity = Severity.parse(self.severity)
        self.confidence = Confidence.parse(self.confidence)
        if self.category not in CATEGORIES:
            raise ValueError(f"unknown category {self.category!r}")

    @property
    def key(self) -> str:
        """Stable identity used for dedup and for baselines across scans."""
        raw = f"{self.rule_id}|{self.file}|{self.line}|{self.title}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    @property
    def location(self) -> str:
        if not self.file:
            return "(project)"
        return f"{self.file}:{self.line}" if self.line else self.file

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["confidence"] = self.confidence.value
        d["id"] = self.key
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        d = {k: v for k, v in d.items() if k != "id"}
        return cls(**d)


def dedup(findings: list[Finding]) -> list[Finding]:
    """Drop exact duplicates (same rule, file, line), keeping the most severe copy.

    A generic code finding on the same line as an AI/agentic finding describes the
    same defect from a weaker angle; it is folded into the AI finding's `related` list.
    """
    best: dict[str, Finding] = {}
    for f in findings:
        cur = best.get(f.key)
        if cur is None or f.severity.rank > cur.severity.rank:
            best[f.key] = f

    ai_by_line: dict[tuple[str, int], Finding] = {}
    for f in best.values():
        if f.category == "ai_agentic" and f.line:
            ai_by_line.setdefault((f.file, f.line), f)
    kept = []
    for f in best.values():
        ai = ai_by_line.get((f.file, f.line)) if f.category == "sast" and f.line else None
        if ai is not None and ai.severity.rank >= f.severity.rank and f.rule_id != "SAST-SECRET":
            ai.extra.setdefault("related", []).append(f.rule_id)
            continue
        kept.append(f)
    return sorted(
        kept,
        key=lambda f: (-f.severity.rank, list(CATEGORIES).index(f.category), f.file, f.line),
    )
