"""P4: threat lifecycle (incremental scan per turn, full scans merged into the same history)."""

import shutil
import time
from pathlib import Path

import pytest

from conftest import FIXTURES
from dashboard import observe_report as R
from observe import capture as C
from observe import rescan as RS
from observe import state as S
from scanner.engine import scan

EVAL_CODE = "import sys\n\ndef run(expr):\n    return eval(expr)\n\nrun(sys.argv[1])\n"
CLEAN_CODE = "import ast\n\ndef run(expr):\n    return ast.literal_eval(expr)\n"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for var in ("CLAUDE_PROJECT_DIR", "CYBERPLUG_OBSERVE", "CYBERPLUG_OBSERVE_DASHBOARD"):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def proj(tmp_path):
    d = tmp_path / "proj"
    d.mkdir()
    (d / "app.py").write_text(EVAL_CODE, encoding="utf-8")
    (d / "other.py").write_text(EVAL_CODE, encoding="utf-8")
    return d


def threats(root):
    return {t["file"]: t for t in S.load(root)["threats"]}


# --- engine: incremental scans ------------------------------------------------------

def test_only_limits_detectors_and_findings_to_the_given_files(tmp_path):
    project = tmp_path / "flask"
    shutil.copytree(FIXTURES / "flask_app", project)
    full = scan(project, network=False, persist=False)
    assert {f.file for f in full.findings} > {"app.py"}
    part = scan(project, network=False, only=["app.py"])
    assert part.findings and {f.file for f in part.findings} == {"app.py"}
    assert part.files_scanned == 1


def test_incremental_scan_never_persists(proj):
    scan(proj, network=False, only=["app.py"], persist=True)
    assert not (proj / ".cyberplug").exists()


# --- full scans feed the threat history -------------------------------------------------

def test_full_scan_opens_then_fixes_threats(tmp_path):
    project = tmp_path / "agent"
    shutil.copytree(FIXTURES / "ai_agent_py", project)
    first = scan(project, network=False)
    t = S.load(project)["threats"]
    assert len(t) == len({S.threat_fingerprint(f.rule_id, f.file, f.snippet or f.title) for f in first.findings})
    assert all(x["state"] == "open" and x["origin"] == "static" for x in t)
    (project / "agent.py").unlink()
    scan(project, network=False)
    states = {x["file"]: x["state"] for x in S.load(project)["threats"]}
    assert states.get("agent.py") == "fixed"


def test_category_limited_scan_only_fixes_its_categories(tmp_path):
    project = tmp_path / "agent"
    shutil.copytree(FIXTURES / "ai_agent_py", project)
    scan(project, network=False)
    (project / "agent.py").unlink()
    scan(project, network=False, categories=["deps"])
    ai = [x for x in S.load(project)["threats"] if x["category"] == "ai_agentic"]
    assert ai and all(x["state"] == "open" for x in ai)


def test_full_scan_respects_observe_opt_out(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERPLUG_OBSERVE", "off")
    project = tmp_path / "agent"
    shutil.copytree(FIXTURES / "ai_agent_py", project)
    scan(project, network=False)
    assert not S.state_path(project).exists()


def test_scan_survives_locked_observe_state(tmp_path):
    project = tmp_path / "agent"
    shutil.copytree(FIXTURES / "ai_agent_py", project)
    (S.observe_dir(project) / S.LOCK_FILE).write_text("held")
    res = scan(project, network=False)  # must not raise
    assert res.findings and any("Progress tracking not updated" in n for n in res.notes)


# --- the rescan worker ------------------------------------------------------------------

def test_rescan_opens_and_fixes_only_in_changed_files(proj):
    S.update(proj, lambda st: S.start_session(st, "s1"))
    out = RS.rescan(proj, [str(proj / "app.py")], "s1")
    assert out["files"] == ["app.py"] and out["opened"]
    assert set(threats(proj)) == {"app.py"}  # other.py has the same bug but wasn't touched this turn
    (proj / "app.py").write_text(CLEAN_CODE, encoding="utf-8")
    out = RS.rescan(proj, ["app.py"], "s1")
    assert out["fixed"] and threats(proj)["app.py"]["state"] == "fixed"
    scans = [e for e in C.read_events(proj, "s1") if e["event"] == "scan"]
    assert [(e["opened"] > 0, e["fixed"] > 0) for e in scans] == [(True, False), (False, True)]
    assert "1 fixed" in scans[-1]["detail_untrusted"]
    assert R.default_path(proj).exists()


def test_rescan_of_deleted_file_marks_its_threats_fixed(proj):
    RS.rescan(proj, ["app.py"], "s1")
    (proj / "app.py").unlink()
    assert RS.rescan(proj, ["app.py"], "s1")["fixed"]


def test_rescan_ignores_paths_outside_the_project(proj, tmp_path):
    outside = tmp_path / "elsewhere.py"
    outside.write_text(EVAL_CODE, encoding="utf-8")
    out = RS.rescan(proj, [str(outside)], "s1")
    assert out["files"] == [] and not S.state_path(proj).exists()


# --- the Stop hook starts it ------------------------------------------------------------

def test_files_changed_this_turn():
    events = [
        {"event": "tool", "ok": True, "files": ["old.py"]},
        {"event": "prompt"},
        {"event": "tool", "ok": True, "files": ["a.py"]},
        {"event": "tool", "ok": False, "files": ["failed.py"]},
        {"event": "tool", "ok": True, "files": ["/abs/outside.py", "C:/x/y.py", "b.py", "a.py"]},
        {"event": "turn_end"},
    ]
    assert sorted(C.files_changed_this_turn(events)) == ["a.py", "b.py"]


def _turn(root, edit=True):
    C.handle({"hook_event_name": "UserPromptSubmit", "session_id": "s1", "cwd": str(root), "prompt": "fix it"})
    if edit:
        C.handle({"hook_event_name": "PostToolUse", "session_id": "s1", "cwd": str(root), "tool_name": "Edit",
                  "tool_use_id": "t1", "tool_input": {"file_path": str(root / "app.py")}, "tool_response": {}})
    C.handle({"hook_event_name": "Stop", "session_id": "s1", "cwd": str(root), "stop_hook_active": False})


def test_stop_starts_rescan_with_this_turns_files(proj, monkeypatch):
    monkeypatch.setenv("CYBERPLUG_OBSERVE_RESCAN", "on")
    calls = []
    monkeypatch.setattr(C, "start_rescan", lambda root, sid, files: calls.append((sid, files)) or True)
    _turn(proj)
    _turn(proj, edit=False)  # a turn with no edits starts nothing
    assert calls == [("s1", ["app.py"])]


def test_rescan_opt_out(proj, monkeypatch):
    monkeypatch.setenv("CYBERPLUG_OBSERVE_RESCAN", "off")
    calls = []
    monkeypatch.setattr(C, "start_rescan", lambda *a: calls.append(a))
    _turn(proj)
    assert calls == []


def test_no_interpreter_means_no_rescan_and_no_install(proj, monkeypatch, tmp_path):
    import mcp_server.launch as launch

    monkeypatch.setattr(launch, "_has_deps", lambda: False)
    monkeypatch.setattr(launch, "_candidate_envs", lambda: [tmp_path / "no-venv-a", tmp_path / "no-venv-b"])
    assert C.start_rescan(proj, "s1", ["app.py"]) is False
    assert not (tmp_path / "no-venv-b").exists()


def test_detached_rescan_end_to_end(proj, monkeypatch):
    """The real thing: Stop spawns the worker, which records the threat after the hook returned."""
    monkeypatch.setenv("CYBERPLUG_OBSERVE_RESCAN", "on")
    started = time.perf_counter()
    _turn(proj)
    assert time.perf_counter() - started < 5  # the hook did not wait for the scan
    deadline = time.time() + 60
    while time.time() < deadline:
        t = threats(proj) if S.state_path(proj).exists() else {}
        if "app.py" in t:
            break
        time.sleep(0.25)
    else:
        log = proj / ".cyberplug" / "observe" / "rescan.log"
        pytest.fail("rescan never recorded a threat" + (": " + log.read_text() if log.exists() else ""))
    assert t["app.py"]["state"] == "open" and "other.py" not in t
