"""Each seeded defect in tests/fixtures is reported; the clean fixture stays clean."""

import pytest

from conftest import rule_ids

EXPECTED = {
    "ai_agent_py": {
        "AI-OUTPUT-TO-SINK", "AI-TOOL-EXEC", "AI-TOOL-NO-APPROVAL", "AI-TOOL-UNVALIDATED-ARG",
        "AI-SYSTEM-PROMPT-DYNAMIC", "AI-NO-ITERATION-CAP", "AI-REMOTE-CODE-MODEL", "SAST-SECRET",
        "DEP-LOOKALIKE", "DEP-UNPINNED",
    },
    "mcp_server_py": {"AI-TOOL-EXEC", "AI-TOOL-UNVALIDATED-ARG", "AI-MCP-PUBLIC-BIND"},
    "claude_config": {
        "CC-BASH-ANY", "CC-BASH-RUNNER", "CC-WEBFETCH-ANY", "CC-BYPASS-MODE", "CC-AUTO-TRUST-MCP",
        "CC-HOOK-REMOTE-EXEC", "CC-MCP-UNPINNED", "CC-MCP-INLINE-SECRET", "CC-MCP-PLAINTEXT", "CC-NO-SECRET-DENY",
    },
    "flask_app": {
        "SAST-PY-SQL", "SAST-PY-SSRF", "SAST-PY-TLS-OFF", "SAST-PY-YAML", "INF-DEBUG-MODE", "INF-DOCKER-ROOT",
        "INF-DOCKER-LATEST", "INF-GHA-EXPR-IN-RUN", "INF-GHA-WRITE-ALL", "INF-GHA-UNPINNED-ACTION", "AI-CI-UNGATED-AGENT",
    },
    "node_app": {"AI-OUTPUT-AS-HTML", "SAST-JS-CHILD-PROCESS", "DEP-LOOKALIKE", "DEP-UNPINNED"},
}


@pytest.mark.parametrize("fixture", sorted(EXPECTED))
def test_seeded_defects_are_reported(scan_fixture, fixture):
    found = rule_ids(scan_fixture(fixture))
    missing = EXPECTED[fixture] - found
    assert not missing, f"{fixture}: missing {sorted(missing)}"


def test_clean_fixture_has_no_medium_or_worse(scan_fixture):
    result = scan_fixture("clean_py")
    serious = [f for f in result.findings if f.severity.rank >= 2]
    assert serious == [], [f"{f.rule_id} {f.location}" for f in serious]
    assert result.scorecard.score == 100


def test_nested_projects_match_standalone(scan_fixture):
    """Monorepo layout: scanning the parent finds what scanning each child finds."""
    total = sum(len(scan_fixture(name).findings) for name in [*EXPECTED, "clean_py"])
    assert len(scan_fixture(".").findings) == total


def test_stack_fingerprint_selects_strategies(scan_fixture):
    r = scan_fixture("claude_config")
    ran = {s.category: s.ran for s in r.strategies}
    assert ran["claude_config"] is True
    assert ran["deps"] is False  # no manifests in that fixture
    assert {"Claude Code", "MCP config"} <= r.profile.agent_config
    r = scan_fixture("ai_agent_py")
    assert {"Anthropic SDK", "LangChain"} <= r.profile.ai_frameworks


def test_generic_finding_folded_into_ai_finding(scan_fixture):
    r = scan_fixture("ai_agent_py")
    sink = next(f for f in r.findings if f.rule_id == "AI-OUTPUT-TO-SINK")
    assert "SAST-PY-EVAL" in sink.extra.get("related", [])
    assert "SAST-PY-EVAL" not in rule_ids(r)
