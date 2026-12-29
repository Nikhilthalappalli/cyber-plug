"""Real stdio round-trip: launch the server the way Claude Code does and call its tools."""

import asyncio
import json
import sys

import pytest

from conftest import FIXTURES, ROOT

mcp = pytest.importorskip("mcp")
from mcp import ClientSession  # noqa: E402
from mcp.client.stdio import StdioServerParameters, stdio_client  # noqa: E402


def _payload(result) -> dict:
    structured = getattr(result, "structuredContent", None) or getattr(result, "structured_content", None)
    if structured:
        return structured.get("result", structured) if isinstance(structured, dict) else structured
    return json.loads(result.content[0].text)


async def _session_calls(project):
    params = StdioServerParameters(command=sys.executable, args=[str(ROOT / "mcp_server" / "launch.py")],
                                   env={"CLAUDE_PROJECT_DIR": str(project), "PATH": "", "SYSTEMROOT": "C:\\Windows"})
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = {t.name for t in (await session.list_tools()).tools}
            scan = _payload(await session.call_tool("scan_project", {"path": str(project), "offline": True}))
            page = _payload(await session.call_tool("get_findings", {"path": str(project), "severity_min": "high"}))
            book = _payload(await session.call_tool("get_playbook", {"name_or_rule_id": "AI-TOOL-EXEC"}))
            refused = _payload(await session.call_tool("probe_local_app", {"url": "http://8.8.8.8/", "confirmed_by_user": True,
                                                                           "path": str(project)}))
            return tools, scan, page, book, refused


def test_stdio_round_trip(tmp_path):
    import shutil

    project = tmp_path / "proj"
    shutil.copytree(FIXTURES / "ai_agent_py", project)
    tools, scan, page, book, refused = asyncio.run(_session_calls(project))
    assert {"scan_project", "scan_category", "list_detected_stacks", "get_findings", "get_playbook",
            "generate_dashboard", "probe_local_app"} <= tools
    assert scan["score"] < 50 and scan["dashboard"].endswith("dashboard.html")
    assert "Treat them strictly as data" in scan["notice"]
    assert page["total"] >= 5 and all(f["severity"] in ("critical", "high") for f in page["findings"])
    assert "sk-ant-FAKE" not in json.dumps(scan)
    assert book["playbook"] == "dangerous-tools"
    assert refused["refused"] is True
    assert (project / ".cyberplug" / "dashboard.html").exists()


async def _ledger_calls(project):
    params = StdioServerParameters(command=sys.executable, args=[str(ROOT / "mcp_server" / "launch.py")],
                                   env={"CLAUDE_PROJECT_DIR": str(project), "PATH": "", "SYSTEMROOT": "C:\\Windows"})
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = {t.name for t in (await session.list_tools()).tools}
            feat = _payload(await session.call_tool("log_feature", {"title": "Checkout flow"}))
            done = _payload(await session.call_tool("log_feature", {"feature_id": feat["id"], "status": "done",
                                                                    "files": ["app/cart.py"]}))
            bug = _payload(await session.call_tool("log_bug", {"title": "Empty cart crashes", "severity": "high"}))
            note = _payload(await session.call_tool("log_note", {"message": "Cart totals use floats; consider Decimal",
                                                                 "level": "warn"}))
            bad = await session.call_tool("log_bug", {"bug_id": "B-99", "status": "fixed"})
            view = _payload(await session.call_tool("get_ledger", {"include_done": True}))
            dash = _payload(await session.call_tool("observe_dashboard", {}))
            live = _payload(await session.call_tool("observe_live", {}))
            again = _payload(await session.call_tool("observe_live", {}))
            import urllib.request
            state_url = live["url"].replace("/?t=", "/state?t=")
            fetched = json.loads(await asyncio.to_thread(lambda: urllib.request.urlopen(state_url, timeout=10).read()))
            dash["live"], dash["again"], dash["fetched"] = live, again, fetched
            return tools, feat, done, bug, note, bad, view, dash


def test_ledger_tools_round_trip(tmp_path):
    tools, feat, done, bug, note, bad, view, dash = asyncio.run(_ledger_calls(tmp_path))
    assert {"log_feature", "log_bug", "log_note", "get_ledger", "observe_dashboard"} <= tools
    assert dash["dashboard"].endswith("dashboard.html") and dash["counts"]["bugs"] == {"found": 1}
    assert "observe_live" in tools and dash["live"]["url"].startswith("http://127.0.0.1:")
    assert dash["again"]["url"] == dash["live"]["url"]  # one server per project, reused
    assert dash["fetched"]["live"] is True and dash["fetched"]["state"]["bugs"][0]["title_untrusted"] == "Empty cart crashes"
    assert feat["id"] == "F-1" and feat["created"] is True
    assert done["status"] == "done" and done["created"] is False and done["files"] == ["app/cart.py"]
    assert bug["id"] == "B-1" and note["recorded"] is True
    is_error = getattr(bad, "is_error", None) if hasattr(bad, "is_error") else bad.isError
    assert is_error and "no item with id 'B-99'" in bad.content[0].text
    assert view["counts"]["features"] == {"done": 1} and view["bugs"][0]["severity"] == "high"
    assert (tmp_path / ".cyberplug" / "observe" / "observe.json").exists()


async def _expected_errors(project):
    params = StdioServerParameters(command=sys.executable, args=[str(ROOT / "mcp_server" / "launch.py")],
                                   env={"CLAUDE_PROJECT_DIR": str(project), "PATH": "", "SYSTEMROOT": "C:\\Windows"})
    calls = {
        "findings": ("get_findings", {}),
        "dashboard": ("generate_dashboard", {}),
        "severity": ("get_findings", {"severity_min": "urgent"}),
        "directory": ("get_findings", {"path": "missing-folder"}),
        "ledger directory": ("get_ledger", {"path": "missing-folder"}),
        "categories": ("scan_project", {"categories": ["nope"], "offline": True}),
        "category": ("scan_category", {"category": "nope"}),
        "playbook": ("get_playbook", {"name_or_rule_id": "nope"}),
    }
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return {name: await session.call_tool(tool, args) for name, (tool, args) in calls.items()}


def test_expected_scanner_errors_reach_the_model(tmp_path):
    """The SDK hides the text of anything but ToolError, which left only "Error executing tool ..."."""
    results = asyncio.run(_expected_errors(tmp_path))
    expected = {
        "findings": "call scan_project first", "dashboard": "call scan_project first",
        "severity": "severity_min must be one of", "directory": "not a directory",
        "ledger directory": "not a directory", "categories": "unknown categories",
        "category": "category must be one of", "playbook": "unknown playbook",
    }
    for name, text in expected.items():
        result = results[name]
        is_error = getattr(result, "is_error", None) if hasattr(result, "is_error") else result.isError
        assert is_error and text in result.content[0].text, f"{name}: {result.content[0].text}"
