from scanner.findings import Finding
from scanner.scoring import category_level, score


def mk(sev, conf="high", cat="sast", line=1):
    return Finding(rule_id=f"T-{sev}-{line}", title="t", category=cat, severity=sev, confidence=conf,
                   file="a.py", line=line, description="d")


def test_no_findings_is_perfect():
    card = score([])
    assert (card.score, card.grade, card.level) == (100, "A", "none")


def test_single_critical_ai_finding():
    card = score([mk("critical", cat="ai_agentic")])
    # risk = 25 * 1.0 * 1.25 = 31.25 -> 100 * 40 / 71.25
    assert card.score == 56
    assert card.level == "high"
    ai = next(c for c in card.categories if c.category == "ai_agentic")
    assert ai.level == "critical"


def test_low_confidence_counts_less():
    assert score([mk("high", conf="low")]).score > score([mk("high", conf="high")]).score


def test_scoring_is_deterministic():
    findings = [mk("high", line=i) for i in range(5)] + [mk("medium", cat="deps", line=9)]
    assert score(findings).to_dict() == score(list(reversed(findings))).to_dict()


def test_many_highs_escalate_category():
    assert category_level([mk("high", line=i) for i in range(3)]) == "critical"
    assert category_level([mk("high", line=i) for i in range(2)]) == "high"
