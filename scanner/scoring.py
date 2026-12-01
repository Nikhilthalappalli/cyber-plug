"""Turns findings into a 0-100 posture score, a letter grade and per-category threat levels."""

from __future__ import annotations

from dataclasses import dataclass

from .findings import CATEGORIES, Confidence, Finding, Severity

SEVERITY_WEIGHT = {
    Severity.CRITICAL: 25.0,
    Severity.HIGH: 10.0,
    Severity.MEDIUM: 4.0,
    Severity.LOW: 1.0,
    Severity.INFO: 0.0,
}

CONFIDENCE_FACTOR = {
    Confidence.HIGH: 1.0,
    Confidence.MEDIUM: 0.7,
    Confidence.LOW: 0.4,
}

# The focus areas count a little more toward the posture score.
CATEGORY_FACTOR = {"ai_agentic": 1.25, "claude_config": 1.25}

# Score halves once the weighted risk reaches this value; keeps the curve from
# collapsing to 0 on large repos while still punishing a single critical hard.
HALF_SCORE_RISK = 40.0

LEVELS = ("critical", "high", "medium", "low", "none")


@dataclass
class CategoryScore:
    category: str
    label: str
    level: str
    counts: dict[str, int]
    risk: float

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass
class ScoreCard:
    score: int
    grade: str
    level: str
    risk: float
    counts: dict[str, int]
    categories: list[CategoryScore]

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "grade": self.grade,
            "level": self.level,
            "risk": round(self.risk, 2),
            "counts": self.counts,
            "categories": [c.to_dict() for c in self.categories],
        }


def finding_risk(f: Finding) -> float:
    return SEVERITY_WEIGHT[f.severity] * CONFIDENCE_FACTOR[f.confidence] * CATEGORY_FACTOR.get(f.category, 1.0)


def _counts(findings: list[Finding]) -> dict[str, int]:
    counts = {s.value: 0 for s in Severity}
    for f in findings:
        counts[f.severity.value] += 1
    return counts


def category_level(findings: list[Finding]) -> str:
    """Worst credible severity, escalated when findings pile up."""
    credible = [f for f in findings if f.confidence != Confidence.LOW] or findings
    if not credible:
        return "none"
    worst = max(f.severity.rank for f in credible)
    highs = sum(1 for f in credible if f.severity.rank >= Severity.HIGH.rank)
    if worst == Severity.HIGH.rank and highs >= 3:
        worst = Severity.CRITICAL.rank
    return {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "none"}[worst]


def grade_for(score: int) -> str:
    for threshold, grade in ((90, "A"), (80, "B"), (65, "C"), (50, "D")):
        if score >= threshold:
            return grade
    return "F"


def level_for(score: int) -> str:
    if score < 40:
        return "critical"
    if score < 60:
        return "high"
    if score < 80:
        return "medium"
    if score < 100:
        return "low"
    return "none"


def score(findings: list[Finding]) -> ScoreCard:
    risk = sum(finding_risk(f) for f in findings)
    value = round(100 * HALF_SCORE_RISK / (HALF_SCORE_RISK + risk))
    cats = []
    for cat, label in CATEGORIES.items():
        subset = [f for f in findings if f.category == cat]
        cats.append(
            CategoryScore(
                category=cat,
                label=label,
                level=category_level(subset),
                counts=_counts(subset),
                risk=round(sum(finding_risk(f) for f in subset), 2),
            )
        )
    return ScoreCard(
        score=value,
        grade=grade_for(value),
        level=level_for(value),
        risk=risk,
        counts=_counts(findings),
        categories=cats,
    )
