"""P3: the progress dashboard (payload, template safety, CLI, auto-refresh, real render)."""

import base64
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import ROOT, install_state
from dashboard import observe_report as R
from observe import capture as C
from observe import state as S

FIX = Path(__file__).resolve().parent / "fixtures" / "observe"
TEMPLATE = ROOT / "dashboard" / "observe.html"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for var in ("CLAUDE_PROJECT_DIR", "CYBERPLUG_OBSERVE", "CYBERPLUG_OBSERVE_DASHBOARD"):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def project(tmp_path):
    d = tmp_path / "demo"
    (d / ".cyberplug" / "observe" / "sessions").mkdir(parents=True)
    install_state(d, json.loads((FIX / "sample_state.json").read_text(encoding="utf-8")))
    shutil.copy(FIX / "sample_events.jsonl", d / ".cyberplug" / "observe" / "sessions" / "sess-demo-1.jsonl")
    return d


def decode(html: str) -> dict:
    m = re.search(r'id="cyberplug-observe" type="application/octet-stream">([^<]+)<', html)
    return json.loads(base64.b64decode(m.group(1)).decode("utf-8"))


# --- payload ----------------------------------------------------------------------

def test_payload_carries_state_and_timelines(project):
    p = R.build_payload(project)
    assert p["state"]["features"][0]["id"] == "F-1"
    assert len(p["timelines"]["sess-demo-1"]) == 16 and p["timeline_truncated"]["sess-demo-1"] is False
    assert p["security_report"] is None


def test_payload_truncates_long_timelines_and_limits_sessions(project):
    p = R.build_payload(project, max_events=5)
    assert len(p["timelines"]["sess-demo-1"]) == 5 and p["timeline_truncated"]["sess-demo-1"] is True
    assert p["timelines"]["sess-demo-1"][-1]["event"] == "session_end"  # the most recent are kept
    st = S.load(project)
    for i in range(8):
        S.start_session(st, f"s{i}")
    assert len(R.build_payload(project, st, sessions=3)["timelines"]) == 3


def test_payload_links_security_report_when_present(project):
    (project / ".cyberplug" / "dashboard.html").write_text("<html></html>")
    assert R.build_payload(project)["security_report"] == "../dashboard.html"


# --- template safety --------------------------------------------------------------

def test_render_embeds_data_only_as_base64(project):
    st = S.load(project)
    S.upsert_feature(st, title='<img src=x onerror=alert(1)></script><script>alert(2)</script>')
    html = R.render(R.build_payload(project, st))
    assert "onerror=alert" not in html and "<script>alert" not in html
    assert R.PLACEHOLDER not in html
    assert any("onerror" in f["title_untrusted"] for f in decode(html)["state"]["features"])


def test_template_has_strict_csp_and_no_network_or_html_sinks():
    html = TEMPLATE.read_text(encoding="utf-8")
    assert "default-src 'none'" in html
    script = html.split('<script>', 1)[1]
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert sink not in script, sink
    urls = set(re.findall(r"https?://[^\s\"')]+", html))
    assert urls <= {"http://www.w3.org/2000/svg"}, urls


def test_template_placeholder_appears_once():
    assert TEMPLATE.read_text(encoding="utf-8").count(R.PLACEHOLDER) == 1


# --- writing it -------------------------------------------------------------------

def test_write_default_location(project):
    out = R.write(project)
    assert out == project / ".cyberplug" / "observe" / "dashboard.html"
    assert decode(out.read_text(encoding="utf-8"))["state"]["bugs"][0]["status"] == "fixed"


def test_cli_observe_report(project, tmp_path):
    out = tmp_path / "custom.html"
    r = subprocess.run([sys.executable, str(ROOT / "cyberplug.py"), "observe", "report", str(project), "--out", str(out)],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert "Features: 1 done, 1 planned" in r.stdout and "Threats: 1 fixed, 2 open" in r.stdout
    assert out.is_file()


def test_cli_observe_report_rejects_missing_dir(tmp_path):
    r = subprocess.run([sys.executable, str(ROOT / "cyberplug.py"), "observe", "report", str(tmp_path / "nope")],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 2 and "not a directory" in r.stderr


def _stop(root):
    return {"hook_event_name": "Stop", "session_id": "s1", "cwd": str(root), "stop_hook_active": False}


def test_dashboard_refreshes_at_turn_end(tmp_path):
    C.handle({"hook_event_name": "UserPromptSubmit", "session_id": "s1", "cwd": str(tmp_path), "prompt": "hi"})
    assert not R.default_path(tmp_path).exists()  # not on every event
    C.handle(_stop(tmp_path))
    html = R.default_path(tmp_path).read_text(encoding="utf-8")
    assert decode(html)["timelines"]["s1"][-1]["event"] == "turn_end"


def test_dashboard_refresh_opt_out(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERPLUG_OBSERVE_DASHBOARD", "off")
    C.handle(_stop(tmp_path))
    assert not R.default_path(tmp_path).exists()


# --- a real browser render (skipped where no Chrome/Edge is installed) ---------------

def _browser():
    for name in ("chrome", "google-chrome", "chromium", "msedge"):
        if shutil.which(name):
            return shutil.which(name)
    for p in (r"C:\Program Files\Google\Chrome\Application\chrome.exe",
              r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"):
        if os.path.exists(p):
            return p
    return None


@pytest.mark.skipif(_browser() is None, reason="no Chrome or Edge for a headless render")
@pytest.mark.parametrize("which", ["sample", "empty"])
def test_page_renders_in_a_real_browser(project, tmp_path, which):
    root = project if which == "sample" else (tmp_path / "empty")
    root.mkdir(exist_ok=True)
    out = R.write(root)
    r = subprocess.run([_browser(), "--headless=new", "--disable-gpu", "--virtual-time-budget=3000", "--dump-dom",
                        out.resolve().as_uri()], capture_output=True, text=True, timeout=90,
                       encoding="utf-8", errors="replace")
    dom = r.stdout
    if which == "sample":
        assert "Claude finished one feature and fixed one bug" in dom
        assert "Password reset endpoint" in dom and "Reset token never expires" in dom
        assert "Session trace" in dom and "<svg" in dom
        assert "Open threats over time" in dom and "Commands" in dom and "Tokens" in dom
        assert "Add a password reset endpoint" in dom and "log_feature" in dom
        assert '<div class="summary" id="summary"><p>In the last session' in dom
    else:  # the script source is in the DOM too, so check the rendered elements
        assert '<div class="summary" id="summary"><p>Nothing recorded yet.</p>' in dom
        assert '<p class="empty">No sessions recorded yet.</p>' in dom


def test_long_commands_never_widen_the_page(tmp_path):
    """A 600-character test command must wrap or scroll inside its card, never make the page scroll sideways."""
    from cdp import Browser, find_browser

    exe = find_browser()
    if exe is None:
        pytest.skip("no Chrome or Edge for a layout check")
    long_cmd = "cd /very/long/project/path && " + " ".join(f"--option-{i}=value" for i in range(40)) + " && pytest -q tests"
    C.handle({"hook_event_name": "UserPromptSubmit", "session_id": "s1", "cwd": str(tmp_path), "prompt": "run it"})
    for ok in (False, True):
        name = "PostToolUse" if ok else "PostToolUseFailure"
        extra = {"tool_response": {"stdout": "3 passed"}} if ok else {"error": "Exit code 1\n" + "x" * 400}
        C.handle({"hook_event_name": name, "session_id": "s1", "cwd": str(tmp_path), "tool_name": "Bash",
                  "tool_use_id": f"t{ok}", "tool_input": {"command": long_cmd}, **extra})
    out = R.write(tmp_path)
    b = Browser(exe).open(out.resolve().as_uri())
    try:
        b.wait_for("document.querySelector('#views a')")
        for width in (1280, 390):
            b.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": 900, "deviceScaleFactor": 1, "mobile": width < 600})
            for view in ("overview", "activity", "log"):
                b.eval(f"location.hash = '#/{view}'")
                assert b.wait_for(f"document.querySelector('.view[data-view={view}]').hidden === false")
                # charts redraw 0.12 s after a resize; judge the settled layout, as a reader sees it
                settled = b.wait_for("document.documentElement.scrollWidth <= document.documentElement.clientWidth", seconds=3)
                page = b.eval("document.documentElement.scrollWidth")
                culprit = b.eval("""JSON.stringify(Array.from(document.querySelectorAll('body *')).filter(e => e.getBoundingClientRect().right > document.documentElement.clientWidth + 1)
                    .slice(0, 4).map(e => [e.tagName, String(e.className.baseVal !== undefined ? e.className.baseVal : e.className), Math.round(e.getBoundingClientRect().right)]))""")
                assert settled, f"{view} at {width}px is {page}px wide; widest elements: {culprit}"
    finally:
        b.close()
