"""Turns Claude Code hook payloads into observe events and state updates.

Two outputs per payload:
  1. one JSON line appended to .cyberplug/observe/sessions/<session>.jsonl (the timeline), and
  2. a state update through observe.state.update (counters, sessions, threats).

Event line fields (all optional except ts/event/session):
  ts, event, session, agent, tool, tool_use_id, target_untrusted, files, ok, duration_ms,
  test ("pass"|"fail"), detail_untrusted, rule, decision
Event names: session_start, prompt, tool, subagent_start, subagent_stop, compact, turn_end,
session_end, guard.

Everything here is best effort: the hook entry point swallows errors, and nothing in this
module prints. Stdlib only.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from . import analyzer as A
from . import tokens as T
from . import ledger as L
from . import state as S

SESSIONS_DIR = "sessions"
MAX_EVENT_BYTES = 5 * 1024 * 1024  # per session file; one rotated copy is kept
MAX_SESSION_FILES = 50
DETAIL = 240
LOCK_TIMEOUT = 2.0  # seconds; hook timeouts are 5-10 s and a stuck lock must not eat them

WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
SHELL_TOOLS = {"Bash", "PowerShell"}

TEST_COMMAND = re.compile(
    r"""(?ix)(^|[\s;&|(])(
        pytest | py\.test | python[0-9.]*\s+-m\s+(pytest|unittest) | tox | nox
      | (npm|pnpm|yarn|bun)\s+(run\s+)?test(:\S+)? | npx\s+(jest|vitest|mocha|playwright\s+test)
      | jest | vitest | mocha
      | go\s+test | cargo\s+(test|nextest) | mvn\s+(\S+\s+)*test | gradlew?\s+(\S+\s+)*test
      | dotnet\s+test | rspec | bundle\s+exec\s+rspec | phpunit | mix\s+test | swift\s+test | ctest
    )(\s|$|;|&|\|)"""
)
TEST_FAILED_OUTPUT = re.compile(
    r"(?im)\b\d+\s+(failed|errors?)\b|^FAILED\b|^FAIL\b|Tests:\s+\d+\s+failed|test result: FAILED|^--- FAIL|BUILD FAILURE"
)

# The runner itself could not start: an environment problem, not a test result.
TEST_RUNNER_MISSING = re.compile(
    r"(?i)No module named '?(pytest|unittest|tox|nox)|command not found|is not recognized as an internal or external command"
    r"|is not recognized as the name of a cmdlet|: not found\b|Cannot find module|ENOENT|could not find (a )?(task|command)"
)

# Guard rule -> threat severity. Unknown rules: high when blocked, medium when only flagged.
GUARD_SEVERITY = {
    "remote-script-exec": "critical", "credential-exfiltration": "critical", "destructive-command": "critical",
    "secret-in-command": "high", "ssh-key-write": "high", "secret-in-file": "high",
    "generic-secret-in-command": "medium", "sensitive-file-access": "medium", "sensitive-file-read": "medium",
    "force-push": "medium", "suspicious-package": "medium", "unpinned-mcp-server": "medium",
    "write-outside-project": "medium", "sensitive-path-write": "high", "hidden-text-in-file": "high",
    "suspicious-fetch-url": "high",
}
_GUARD_REASON = re.compile(r"^\[(?P<rule>[\w-]+)\]\s*(?P<why>.*)$")


def enabled() -> bool:
    return os.environ.get("CYBERPLUG_OBSERVE", "").strip().lower() not in {"0", "off", "false", "no"}


def project_root(payload: dict) -> Path:
    return Path(os.environ.get("CLAUDE_PROJECT_DIR") or payload.get("cwd") or os.getcwd()).resolve()


# --- event normalization ----------------------------------------------------------

def _files(tool: str, tool_input: dict) -> list[str]:
    if tool not in WRITE_TOOLS:
        return []
    path = tool_input.get("file_path") or tool_input.get("notebook_path")
    return [str(path)] if path else []


def _target(tool: str, tool_input: dict, root: Path | None = None) -> str:
    """What the call acted on: the command, a project-relative path, a URL or a query."""
    if tool in SHELL_TOOLS:
        return str(tool_input.get("command") or "")
    for key in ("file_path", "notebook_path", "path"):
        if tool_input.get(key):
            return S.clean_path(str(tool_input[key]), str(root) if root else None)
    for key in ("url", "pattern", "query", "skill", "description"):
        if tool_input.get(key):
            return str(tool_input[key])
    return ""


_SEGMENT = re.compile(r"&&|\|\||;|\n|(?<![|])\|(?![|])")  # &&, ||, ;, newline, or a single pipe
_REDIRECT = re.compile(r"(?<!\S)\d?>>?\s*(?:&\d|\S+)")


def test_key(command: str) -> str:
    """The test invocation inside a shell command, so `cd app && pytest -q; echo done` and
    `pytest -q` count as the same test run. Falls back to the whole command."""
    for part in _SEGMENT.split(command):
        part = " ".join(_REDIRECT.sub(" ", part).split())  # `2>&1`, `> out.log` don't change which test runs
        if part and TEST_COMMAND.search(" " + part + " "):
            return part
    return " ".join(command.split())


def run_key(ev: dict) -> str:
    """What identifies a command for comparisons: the test part when there is one."""
    return ev.get("test_cmd") or ev.get("target_untrusted") or ""


def _count_lines(text) -> int:
    return len(str(text).splitlines()) if text else 0


def _lines_changed(tool: str, tool_input: dict) -> int:
    """Rough size of a write: lines removed plus lines added. Only the count is kept, never the text."""
    if tool == "Write":
        return _count_lines(tool_input.get("content"))
    if tool == "Edit":
        return _count_lines(tool_input.get("old_string")) + _count_lines(tool_input.get("new_string"))
    if tool == "MultiEdit":
        edits = tool_input.get("edits") if isinstance(tool_input.get("edits"), list) else []
        return sum(_count_lines(e.get("old_string")) + _count_lines(e.get("new_string")) for e in edits if isinstance(e, dict))
    if tool == "NotebookEdit":
        return _count_lines(tool_input.get("new_source"))
    return 0


def _response_text(resp) -> str:
    if isinstance(resp, dict):
        return "\n".join(str(resp.get(k) or "") for k in ("stdout", "stderr"))
    return str(resp or "")


def _response_failed(resp) -> bool:
    if isinstance(resp, dict):
        for key in ("exitCode", "exit_code", "returncode", "code"):
            if isinstance(resp.get(key), int) and not isinstance(resp.get(key), bool):
                return resp[key] != 0
    return False


def _in_state_dir(path: str, root: Path) -> bool:
    p = path.replace("\\", "/")
    return "/.cyberplug/" in f"/{p}" or p.startswith(".cyberplug/")


def normalize(payload: dict, root: Path) -> dict | None:
    """One timeline event for a hook payload, or None when the event isn't recorded."""
    name = payload.get("hook_event_name")
    ev: dict = {"ts": S.now(), "event": "", "session": S.clean(payload.get("session_id"), 128)}
    if payload.get("agent_id"):
        ev["agent"] = S.clean(payload.get("agent_type") or payload["agent_id"], 64)

    if name == "SessionStart":
        ev.update(event="session_start", detail_untrusted=S.clean(payload.get("source"), 32))
        if payload.get("model"):
            ev["model"] = S.clean(payload["model"], 128)
    elif name == "UserPromptSubmit":
        ev.update(event="prompt", detail_untrusted=S.clean(payload.get("prompt"), DETAIL))
    elif name in ("PostToolUse", "PostToolUseFailure"):
        tool = str(payload.get("tool_name") or "unknown")
        tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
        resp = payload.get("tool_response")
        failed = name == "PostToolUseFailure" or _response_failed(resp)
        ev.update(event="tool", tool=S.clean(tool, 64), tool_use_id=S.clean(payload.get("tool_use_id"), 64),
                  target_untrusted=S.clean(_target(tool, tool_input, root), DETAIL), ok=not failed)
        files = [f for f in _files(tool, tool_input) if not _in_state_dir(f, root)]
        if files:
            ev["files"] = [S.clean_path(f, str(root)) for f in files]
            lines = _lines_changed(tool, tool_input)
            if lines:
                ev["lines"] = lines
        if isinstance(payload.get("duration_ms"), (int, float)):
            ev["duration_ms"] = int(payload["duration_ms"])
        if failed:
            ev["detail_untrusted"] = S.clean(payload.get("error") or _response_text(resp), DETAIL)
        if tool in SHELL_TOOLS and TEST_COMMAND.search(str(tool_input.get("command") or "")):
            interrupted = isinstance(resp, dict) and resp.get("interrupted") is True
            output = f"{payload.get('error') or ''}\n{_response_text(resp)}"
            if not interrupted and not TEST_RUNNER_MISSING.search(output):
                bad = failed or bool(TEST_FAILED_OUTPUT.search(output))
                ev["test"] = "fail" if bad else "pass"
                ev["test_cmd"] = S.clean(test_key(str(tool_input.get("command") or "")), DETAIL)
    elif name == "SubagentStart":
        ev.update(event="subagent_start", agent=S.clean(payload.get("agent_type"), 64))
    elif name == "SubagentStop":
        ev.update(event="subagent_stop", agent=S.clean(payload.get("agent_type"), 64),
                  detail_untrusted=S.clean(payload.get("last_assistant_message"), DETAIL))
        used, _ = T.read_usage(payload.get("agent_transcript_path"), 0)
        if T.total(used):
            ev["tokens"] = used
    elif name == "PreCompact":
        ev.update(event="compact", detail_untrusted=S.clean(payload.get("trigger"), 32))
    elif name == "Stop":
        ev.update(event="turn_end", detail_untrusted=S.clean(payload.get("last_assistant_message"), DETAIL))
    elif name == "SessionEnd":
        ev.update(event="session_end", detail_untrusted=S.clean(payload.get("reason"), 32))
    else:
        return None
    return ev


# --- timeline files ---------------------------------------------------------------

def _safe_name(session: str) -> str:
    name = re.sub(r"[^A-Za-z0-9_-]", "_", session or "unknown")[:80]
    return name or "unknown"


def sessions_dir(root: Path) -> Path:
    d = S.observe_dir(root) / SESSIONS_DIR
    d.mkdir(exist_ok=True)
    return d


def events_path(root: Path, session: str) -> Path:
    return sessions_dir(root) / f"{_safe_name(session)}.jsonl"


def append_event(root: Path, ev: dict) -> Path:
    path = events_path(root, ev.get("session", ""))
    try:
        if path.stat().st_size > MAX_EVENT_BYTES:
            os.replace(path, path.with_name(path.stem + ".1.jsonl"))
    except OSError:
        pass
    line = json.dumps(ev, ensure_ascii=False, separators=(",", ":")) + "\n"
    with open(path, "a", encoding="utf-8") as fh:  # one write per line keeps appends whole
        fh.write(line)
    return path


def prune_sessions(root: Path, keep: int = MAX_SESSION_FILES) -> list[Path]:
    """Delete the timelines of the oldest sessions beyond `keep` (rotated copies go with them)."""
    d = sessions_dir(root)
    main = [p for p in d.glob("*.jsonl") if not p.name.endswith(".1.jsonl")]
    main.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    removed = []
    for p in main[keep:]:
        for f in (p, p.with_name(p.stem + ".1.jsonl")):
            try:
                f.unlink()
                removed.append(f)
            except OSError:
                pass
    return removed


def read_events(root: Path, session: str) -> list[dict]:
    """The session's timeline, oldest first, skipping torn or invalid lines."""
    path = events_path(root, session)
    out: list[dict] = []
    for f in (path.with_name(path.stem + ".1.jsonl"), path):
        try:
            text = f.read_text(encoding="utf-8")
        except OSError:
            continue
        for line in text.splitlines():
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if isinstance(item, dict):
                out.append(item)
    return out


RECENT_BYTES = 512 * 1024


def read_recent_events(root: Path, session: str, max_bytes: int = RECENT_BYTES) -> list[dict]:
    """The tail of the session's timeline: enough for per-turn rules without reading 5 MB per event."""
    path = events_path(root, session)
    try:
        size = path.stat().st_size
    except OSError:
        return []
    if size <= max_bytes:
        return read_events(root, session)
    with open(path, "rb") as fh:
        fh.seek(size - max_bytes)
        chunk = fh.read().decode("utf-8", "replace")
    out: list[dict] = []
    for line in chunk.splitlines()[1:]:  # the first line is probably cut
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            out.append(item)
    return out


# --- state updates ----------------------------------------------------------------

def apply(state: dict, ev: dict, payload: dict, previous_test: str | None = None,
          fix_files: list[str] | tuple = ()) -> None:
    sid, ts = ev["session"], ev["ts"]
    kind = ev["event"]
    if kind == "session_start":
        S.start_session(state, sid, source=str(payload.get("source") or "startup"), model=payload.get("model"), ts=ts)
    elif kind == "prompt":
        S.record_prompt(state, sid, str(payload.get("prompt") or ""), ts=ts)
    elif kind == "tool":
        S.record_tool_call(state, sid, ev["tool"], failed=not ev["ok"], files=ev.get("files", ()),
                           command=payload.get("tool_name") in SHELL_TOOLS, test_status=ev.get("test"), ts=ts)
        if ev.get("test"):
            L.infer_test_outcome(state, ev, previous_test, fix_files=fix_files)
    elif kind == "compact":
        S.record_compaction(state, sid, ts=ts)
    elif kind == "subagent_stop" and ev.get("tokens"):
        S.record_subagent_tokens(state, sid, ev["tokens"], ts=ts)
    elif kind == "session_end":
        S.end_session(state, sid, reason=str(payload.get("reason") or "other"), ts=ts)


STATEFUL = {"session_start", "prompt", "tool", "compact", "session_end", "subagent_stop"}


def files_edited_since_failure(events: list[dict], ev: dict) -> list[str]:
    """Files edited between the last failing run of this test command and now: the likely fix."""
    out: list[str] = []
    for prev in reversed(events):
        if prev.get("event") != "tool":
            continue
        if prev.get("test") == "fail" and run_key(prev) == run_key(ev):
            break
        if prev.get("ok"):
            out.extend(f for f in reversed(prev.get("files", ())) if f not in out)
    return list(reversed(out))[:20]  # in the order they were edited


def turn_tokens(root: Path, payload: dict, ev: dict, recent: list[dict]) -> tuple[dict, int, dict]:
    """(main transcript usage since the last turn, the new offset, subagent usage in this turn)."""
    sess = S.get_session(S.load(root), ev["session"])
    offset = int(sess.get("transcript_offset", 0)) if sess else 0
    main, new_offset = T.read_usage(payload.get("transcript_path"), offset)
    subs = T.zero()
    for e in A.this_turn(recent):
        if e.get("event") == "subagent_stop" and isinstance(e.get("tokens"), dict):
            subs = T.add(subs, e["tokens"])
    return main, new_offset, subs
REFRESH_DASHBOARD_ON = {"turn_end", "session_end"}


def dashboard_enabled() -> bool:
    return os.environ.get("CYBERPLUG_OBSERVE_DASHBOARD", "").strip().lower() not in {"0", "off", "false", "no"}


def rescan_enabled() -> bool:
    return os.environ.get("CYBERPLUG_OBSERVE_RESCAN", "").strip().lower() not in {"0", "off", "false", "no"}


# --- incremental threat check at the end of a turn ------------------------------------

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
RESCAN_SCRIPT = PLUGIN_ROOT / "hooks" / "observe_rescan.py"
MAX_RESCAN_FILES = 200


def is_inside_project(rel: str) -> bool:
    """A project-relative path that can't climb out: not absolute, no drive, no '..' segment."""
    parts = rel.replace("\\", "/").split("/")
    return bool(rel) and not rel.startswith("/") and ":" not in parts[0] and ".." not in parts


def files_changed_this_turn(events: list[dict]) -> list[str]:
    """Project-relative files written by successful tool calls since the last prompt."""
    out: list[str] = []
    for ev in reversed(events):
        if ev.get("event") == "prompt":
            break
        if ev.get("event") == "tool" and ev.get("ok") and ev.get("files"):
            for f in ev["files"]:
                if f not in out and is_inside_project(f):
                    out.append(f)
    return out[:MAX_RESCAN_FILES]


def scanner_python() -> str | None:
    """An interpreter that can run the scanner, without ever installing anything."""
    try:
        from mcp_server.launch import existing_python_with_deps

        return existing_python_with_deps()
    except Exception:  # noqa: BLE001
        return None


def start_rescan(root: Path, session: str, files: list[str]) -> bool:
    """Start the incremental check detached, so the turn never waits for it."""
    import subprocess

    py = scanner_python()
    if not py or not files:
        return False
    argv = [py, "-I", str(RESCAN_SCRIPT), "--session", session, "--", str(root), *files]
    kw: dict = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL,
                "close_fds": True, "cwd": str(root)}
    if os.name == "nt":
        # A hidden console, not DETACHED_PROCESS: a venv's python.exe is a launcher that starts the real
        # interpreter, and with no console at all that child opens a new, visible terminal window.
        kw["creationflags"] = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kw["start_new_session"] = True
    subprocess.Popen(argv, **kw)  # noqa: S603 - fixed argv, our own script
    return True


def handle(payload: dict, root: Path | None = None) -> dict | None:
    """Record one hook payload. Returns the event written, or None when nothing was recorded."""
    if not enabled() or not isinstance(payload, dict):
        return None
    root = (root or project_root(payload)).resolve()
    if not root.is_dir():
        return None
    ev = normalize(payload, root)
    if ev is None:
        return None
    kind = ev["event"]
    needs_timeline = bool(ev.get("test")) or kind in ("turn_end", "compact") or (
        kind == "tool" and (not ev["ok"] or bool(ev.get("files"))))
    recent = read_recent_events(root, ev["session"]) if needs_timeline else []
    previous_test = L.previous_test_status(recent, ev) if ev.get("test") else None
    fix_files = files_edited_since_failure(recent, ev) if ev.get("test") == "pass" and previous_test == "fail" else []
    usage = None
    if kind == "turn_end":
        main, new_offset, subs = turn_tokens(root, payload, ev, recent)
        usage = (main, new_offset, subs)
        if T.total(main) or T.total(subs):
            ev["tokens"] = T.add(main, subs)
        turn_started = next((e["ts"] for e in reversed(recent) if e.get("event") == "prompt"), None)
    append_event(root, ev)
    timeline = recent + [ev]
    analyze = analysis_enabled() and needs_timeline

    if kind in STATEFUL or kind == "turn_end":
        def fn(st: dict) -> None:
            if kind in STATEFUL:
                apply(st, ev, payload, previous_test, fix_files)
            if usage is not None:
                S.record_turn_tokens(st, ev["session"], usage[0], offset=usage[1], turn_started=turn_started,
                                     subagents=usage[2], ts=ev["ts"])
            if analyze:
                A.live_checks(st, timeline, ev)
                if kind == "turn_end":
                    A.turn_checks(st, timeline, ev["session"])

        S.update(root, fn, timeout=LOCK_TIMEOUT)
    if kind == "session_start":
        prune_sessions(root)
    if kind in REFRESH_DASHBOARD_ON and dashboard_enabled():
        from dashboard.observe_report import write as write_dashboard  # lazy: only at turn end

        write_dashboard(root)
    if kind == "turn_end" and rescan_enabled():
        changed = files_changed_this_turn(timeline)
        if changed:
            start_rescan(root, ev["session"], changed)
    return ev


def analysis_enabled() -> bool:
    return os.environ.get("CYBERPLUG_OBSERVE_ANALYSIS", "").strip().lower() not in {"0", "off", "false", "no"}


def context_enabled() -> bool:
    return os.environ.get("CYBERPLUG_OBSERVE_CONTEXT", "").strip().lower() not in {"0", "off", "false", "no"}


def session_start_output(root: Path) -> dict | None:
    """The SessionStart hook's stdout: a short ledger summary for the model, or None."""
    if not enabled() or not context_enabled():
        return None
    text = L.summary_context(S.load(root))
    return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": text}}


# --- guard bridge -----------------------------------------------------------------

def record_guard(root: Path, payload: dict, decision: str, reasons: list[str]) -> list[dict]:
    """Record a guard 'deny' or 'ask' as runtime threats plus one timeline event per rule."""
    if not enabled() or decision not in ("deny", "ask"):
        return []
    root = Path(root).resolve()
    tool = str(payload.get("tool_name") or "unknown")
    tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    target = f"{tool}: {_target(tool, tool_input, root)}"[:160]
    sid = S.clean(payload.get("session_id"), 128)
    blocked = decision == "deny"
    hits = []
    for reason in reasons:
        m = _GUARD_REASON.match(reason)
        rule, why = (m.group("rule"), m.group("why")) if m else ("guard", reason)
        sev = GUARD_SEVERITY.get(rule, "high" if blocked else "medium")
        ev = {"ts": S.now(), "event": "guard", "session": sid, "tool": S.clean(tool, 64), "rule": S.clean(rule, 64),
              "decision": decision, "target_untrusted": S.clean(target, DETAIL), "detail_untrusted": S.clean(why, DETAIL)}
        append_event(root, ev)
        hits.append((rule, why, sev))
    S.update(root, lambda st: [
        S.record_runtime_threat(st, rule_id=rule, title=why, severity=sev, target=target, blocked=blocked,
                                session=sid) for rule, why, sev in hits
    ], timeout=LOCK_TIMEOUT)
    return [{"rule": r, "severity": s} for r, _, s in hits]
