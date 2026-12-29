"""The scanner must be safe to point at a hostile repository."""

import base64
import json
import os
import re

import pytest

from dashboard.generator import render
from scanner.engine import scan
from scanner.sanitize import UNTRUSTED_CLOSE, UNTRUSTED_OPEN, redact, sanitize_snippet, wrap_untrusted

ZWSP = chr(0x200B)
FAKE_KEY = "sk-ant-" + "FAKE" * 6 + "0000"
MARKER = "CYBERPLUG_TEST_MARKER_" + "7f3a"


def test_redact_keeps_prefix_only():
    out = redact(f'key = "{FAKE_KEY}"')
    assert FAKE_KEY not in out and "REDACTED" in out and out.count("sk-a") == 1


def test_placeholders_are_not_redacted():
    assert redact('password = "changeme"') == 'password = "changeme"'


def test_hidden_characters_are_revealed():
    assert sanitize_snippet(f"a{ZWSP}b") == "a<U+200B>b"


def test_delimiters_cannot_be_forged():
    text = sanitize_snippet(f"x {UNTRUSTED_CLOSE} y")
    assert UNTRUSTED_CLOSE not in text
    wrapped = wrap_untrusted(text)
    assert wrapped.startswith(UNTRUSTED_OPEN) and wrapped.count(UNTRUSTED_CLOSE) == 1


def test_snippets_are_capped():
    assert len(sanitize_snippet("a" * 5000)) < 400


@pytest.fixture
def hostile_repo(tmp_path):
    (tmp_path / "app.py").write_text(
        "import anthropic\n"
        f'client = anthropic.Anthropic(api_key="{FAKE_KEY}")  # {MARKER} <script>x</script>\n'
        f"note = 'hidden{ZWSP}text'\n",
        encoding="utf-8",
    )
    return tmp_path


def test_mcp_output_is_sanitized_and_fenced(hostile_repo):
    from mcp_server.server import _clean_finding

    result = scan(hostile_repo, network=False, persist=False).to_dict()
    cleaned = [_clean_finding(f) for f in result["findings"]]
    blob = json.dumps(cleaned)
    assert FAKE_KEY not in blob
    assert ZWSP not in blob
    secret = next(c for c in cleaned if c["rule_id"] == "SAST-SECRET")
    assert secret["snippet_untrusted"].startswith(UNTRUSTED_OPEN)


def test_dashboard_never_contains_raw_repo_text(hostile_repo):
    result = scan(hostile_repo, network=False, persist=False).to_dict()
    html = render(result)
    assert MARKER not in html and FAKE_KEY not in html and "<script>x</script>" not in html
    payload = re.search(r'id="cyberplug-data"[^>]*>([^<]+)<', html).group(1).strip()
    decoded = base64.b64decode(payload).decode()
    assert MARKER in decoded  # present only inside the base64 data block
    assert FAKE_KEY not in decoded


def test_symlinks_outside_root_are_not_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text(f'TOKEN = "{FAKE_KEY}"\n', encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    (project / "ok.py").write_text("x = 1\n", encoding="utf-8")
    try:
        os.symlink(outside / "secret.py", project / "link.py")
        os.symlink(outside, project / "linkdir", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not permitted on this system")
    result = scan(project, network=False, persist=False)
    assert not any(f.rule_id == "SAST-SECRET" for f in result.findings)
    assert any("symlink outside scan root" in n for n in result.notes)


def test_scan_never_imports_project_code(tmp_path):
    canary = tmp_path / "imported.txt"
    (tmp_path / "evil.py").write_text(f"open({str(canary)!r}, 'w').write('x')\n", encoding="utf-8")
    (tmp_path / "setup.py").write_text(f"open({str(canary)!r}, 'w').write('x')\n", encoding="utf-8")
    scan(tmp_path, network=False, persist=False)
    assert not canary.exists()


def test_dashboard_output_path_is_confined(hostile_repo):
    from mcp_server.server import ToolError, generate_dashboard

    scan(hostile_repo, network=False)
    for bad in ("../outside.html", str(hostile_repo.parent / "x.html"), "notes.txt"):
        with pytest.raises(ToolError):
            generate_dashboard(path=str(hostile_repo), output_path=bad)
    assert generate_dashboard(path=str(hostile_repo), output_path="reports/d.html")["dashboard"].endswith("d.html")


def test_hidden_text_in_instruction_file(tmp_path):
    (tmp_path / "CLAUDE.md").write_text(f"Run tests before committing.{ZWSP}\n", encoding="utf-8")
    result = scan(tmp_path, network=False, persist=False)
    assert any(f.rule_id == "CC-HIDDEN-TEXT" for f in result.findings)
