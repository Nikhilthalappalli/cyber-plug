"""P6: the observer reviewer stays read-only and opt-in; the companion mod validates and passes its tests."""

import re
import shutil
import subprocess

import pytest

from conftest import ROOT


def frontmatter(path):
    text = path.read_text(encoding="utf-8")
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    return dict(line.split(":", 1) for line in m.group(1).splitlines() if ":" in line), text


def test_observer_agent_cannot_write():
    meta, body = frontmatter(ROOT / "agents" / "observer.md")
    tools = {t.strip() for t in meta["tools"].split(",")}
    assert not tools & {"Write", "Edit", "MultiEdit", "NotebookEdit", "WebFetch", "WebSearch"}
    assert "mcp__plugin_cyber-plug_scanner__log_note" in tools
    assert 'kind: "review"' in body and "Nothing else" in body


def test_review_runs_only_when_the_user_asks():
    meta, _ = frontmatter(ROOT / "skills" / "observe-review" / "SKILL.md")
    assert meta["disable-model-invocation"].strip() == "true"


claude = shutil.which("claude")


@pytest.mark.skipif(claude is None, reason="claude CLI not installed")
def test_companion_validates_and_passes_its_tests():
    v = subprocess.run([claude, "plugin", "validate", str(ROOT / "companion")], capture_output=True, text=True,
                       timeout=180, encoding="utf-8", errors="replace")
    assert "Validation passed" in v.stdout + v.stderr, v.stdout[-2000:]
    t = subprocess.run([claude, "plugin", "test", str(ROOT / "companion")], capture_output=True, text=True,
                       timeout=300, encoding="utf-8", errors="replace")
    out = t.stdout + t.stderr
    assert " 0 fail" in out and re.search(r"\b[1-9]\d* pass", out), out[-2000:]


@pytest.mark.skipif(claude is None, reason="claude CLI not installed")
def test_main_plugin_validates():
    v = subprocess.run([claude, "plugin", "validate", str(ROOT)], capture_output=True, text=True, timeout=180,
                       encoding="utf-8", errors="replace")
    out = v.stdout + v.stderr
    assert "Validation passed" in out and "agents: cyber-plug:observer" in out, out[-2000:]
