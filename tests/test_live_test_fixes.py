"""0.3.1: fixes for the problems found when the installed plugin was tested in a real session."""

import asyncio
import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import ROOT
from observe import capture as C
from observe import state as S


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for var in ("CLAUDE_PROJECT_DIR", "CYBERPLUG_OBSERVE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("CYBERPLUG_OBSERVE_DASHBOARD", "off")


# --- 1. first start: the stand-in server answers at once while setup runs -------------

def rpc(*messages):
    import mcp_server.launch as launch

    out = io.StringIO()
    launch.serve_setup_stub(io.StringIO("".join(json.dumps(m) + "\n" for m in messages)), out)
    return [json.loads(line) for line in out.getvalue().splitlines()]


def test_setup_stub_speaks_mcp():
    replies = rpc(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "setup_status", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 4, "method": "ping"},
        {"jsonrpc": "2.0", "id": 5, "method": "resources/list"},
    )
    assert [r["id"] for r in replies] == [1, 2, 3, 4, 5]  # the notification got no reply
    assert replies[0]["result"]["protocolVersion"] == "2025-06-18"
    assert "reconnect plugin:cyber-plug:scanner" in replies[0]["result"]["instructions"]
    assert [t["name"] for t in replies[1]["result"]["tools"]] == ["setup_status"]
    assert replies[2]["result"]["content"][0]["type"] == "text"
    assert replies[3]["result"] == {} and replies[4]["error"]["code"] == -32601


def test_setup_stub_connects_with_a_real_mcp_client(tmp_path):
    """What Claude Code sees on first start: a server that connects at once and explains itself."""
    pytest.importorskip("mcp")
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    env = {**os.environ, "CYBERPLUG_FORCE_SETUP_STUB": "1", "CLAUDE_PLUGIN_DATA": str(tmp_path / "data")}

    async def session():
        params = StdioServerParameters(command=sys.executable, args=[str(ROOT / "mcp_server" / "launch.py")], env=env)
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as s:
                started = time.perf_counter()
                await s.initialize()
                took = time.perf_counter() - started
                tools = [t.name for t in (await s.list_tools()).tools]
                result = await s.call_tool("setup_status", {})
                return took, tools, result.content[0].text

    took, tools, text = asyncio.run(session())
    assert took < 10 and tools == ["setup_status"]
    assert "cyber-plug" in text


def test_managed_env_needs_its_ready_marker(tmp_path, monkeypatch):
    import mcp_server.launch as launch

    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path))
    env_dir = tmp_path / "venv"
    py = launch._venv_python(env_dir)
    py.parent.mkdir(parents=True)
    py.write_text("")
    calls = []

    def fake_run(argv, **kw):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 1)  # packages missing: an interrupted install

    monkeypatch.setattr(launch.subprocess, "run", fake_run)
    assert launch._env_ready(env_dir) is False and calls  # not trusted just because python exists
    monkeypatch.setattr(launch.subprocess, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 0))
    assert launch._env_ready(env_dir) is True and (env_dir / launch.READY).exists()
    monkeypatch.setattr(launch.subprocess, "run", lambda *a, **k: pytest.fail("marker present: no re-check"))
    assert launch._env_ready(env_dir) is True


def test_background_install_starts_once_and_hidden(tmp_path, monkeypatch):
    import mcp_server.launch as launch

    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path))
    started = []
    monkeypatch.setattr(launch.subprocess, "Popen", lambda argv, **kw: started.append((argv, kw)))
    assert launch.start_background_install() is True
    assert launch.start_background_install() is False  # the lock says one is already running
    argv, kw = started[0]
    assert argv[-1] == "--install" and len(started) == 1
    if os.name == "nt":
        assert kw["creationflags"] & subprocess.CREATE_NO_WINDOW


# --- 2. a test run is identified by its test command -------------------------------------

@pytest.mark.parametrize("command, key", [
    ("pytest -q tests", "pytest -q tests"),
    ("cd app && /venv/bin/python -m pytest -q tests; cd .. && python -c 'x'", "/venv/bin/python -m pytest -q tests"),
    ("npm test | tee out.log", "npm test"),
    ("echo start\nnpm run test:unit", "npm run test:unit"),
    ("ls -la", "ls -la"),
])
def test_test_key(command, key):
    assert C.test_key(command) == key


def bash(root, n, command, ok):
    p = {"hook_event_name": "PostToolUse" if ok else "PostToolUseFailure", "session_id": "s1", "cwd": str(root),
         "tool_name": "Bash", "tool_use_id": f"t{n}", "tool_input": {"command": command}}
    if ok:
        p["tool_response"] = {"stdout": "3 passed", "stderr": "", "interrupted": False}
    else:
        p["error"] = "Exit code 1\nFAILED tests/test_x.py::test_y"
    return C.handle(p)


def test_cd_prefixed_rerun_closes_the_regression(tmp_path):
    """The exact sequence from the live test: plain pass, plain fail, then a `cd … && pytest …; …` pass."""
    bash(tmp_path, 1, "pytest -q tests", True)
    bash(tmp_path, 2, "pytest -q tests", False)
    C.handle({"hook_event_name": "PostToolUse", "session_id": "s1", "cwd": str(tmp_path), "tool_name": "Edit",
              "tool_use_id": "e1", "tool_input": {"file_path": str(tmp_path / "pricing.py")}, "tool_response": {}})
    bash(tmp_path, 3, "cd playground && pytest -q tests; cd .. && python -c 'print(1)'", True)
    [b] = S.load(tmp_path)["bugs"]
    assert b["title_untrusted"] == "Test regression: pytest -q tests"
    assert b["status"] == "fixed" and b["files"] == ["pricing.py"]


def test_failing_streak_counts_cd_prefixed_runs(tmp_path):
    C.handle({"hook_event_name": "UserPromptSubmit", "session_id": "s1", "cwd": str(tmp_path), "prompt": "go"})
    bash(tmp_path, 1, "pytest -q", False)
    bash(tmp_path, 2, "cd a && pytest -q", False)
    bash(tmp_path, 3, "pytest -q 2>&1; echo done", False)
    assert [i["rule"] for i in S.load(tmp_path)["insights"]] == ["failing-streak"]


# --- 3. no terminal window for the background check -------------------------------------

def test_rescan_starts_with_a_hidden_console(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(C, "scanner_python", lambda: sys.executable)
    monkeypatch.setattr(C.__dict__["subprocess"] if "subprocess" in C.__dict__ else subprocess, "Popen",
                        lambda argv, **kw: seen.append(kw))
    assert C.start_rescan(tmp_path, "s1", ["a.py"]) is True
    if os.name == "nt":
        flags = seen[0]["creationflags"]
        assert flags & subprocess.CREATE_NO_WINDOW and not flags & subprocess.DETACHED_PROCESS
    else:
        assert seen[0]["start_new_session"] is True


# --- 4. the end-of-turn check reads only what it needs ------------------------------------

def test_incremental_scan_does_not_read_unrelated_folders(tmp_path, monkeypatch):
    from scanner import fs
    from scanner.engine import scan

    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "admin.py").write_text("def run(e):\n    return eval(e)\n", encoding="utf-8")
    (tmp_path / "app" / "requirements.txt").write_text("anthropic==0.40\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
    other = tmp_path / "other_project" / "deep"
    other.mkdir(parents=True)
    for i in range(50):
        (other / f"f{i}.py").write_text("eval(x)\n", encoding="utf-8")
    opened = []
    real = fs._is_binary
    monkeypatch.setattr(fs, "_is_binary", lambda p: opened.append(Path(p).relative_to(tmp_path).as_posix()) or real(p))
    r = scan(tmp_path, network=False, only=["app/admin.py"])
    assert {f.file for f in r.findings} == {"app/admin.py"}
    assert not any(o.startswith("other_project") for o in opened)
    assert set(opened) == {"app/admin.py", "app/requirements.txt", "pyproject.toml"}


def test_focused_walk_refuses_paths_outside_the_project(tmp_path):
    from scanner.fs import walk_focused

    outside = tmp_path.parent / "outside.py"
    outside.write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "in.py").write_text("x = 1\n", encoding="utf-8")
    rels = [f.rel for f in walk_focused(tmp_path, ["../outside.py", "in.py"]).files]
    assert rels == ["in.py"]
