"""Live analysis: deterministic rules over the session timeline that turn activity into insights.

Two entry points, both pure functions over (state, events) that add insights via state.add_insight:
  * live_checks(state, events, ev): right after one event (a failed command, an edit, a compaction)
  * turn_checks(state, events, session): when a turn ends

`events` is the session timeline, oldest first, including `ev`. Rules fire at thresholds
(3rd failure, 5th edit...) rather than on every event, and add_insight drops exact repeats,
so the feed stays readable. Stdlib only.
"""

from __future__ import annotations

from pathlib import PurePosixPath

from . import state as S

STREAK_AT = (3, 6, 10)
EDIT_LOOP_AT = (5, 10)
COMPACTIONS_AT = (2, 4)
BIG_DIFF_INFO = 400
BIG_DIFF_WARN = 1000

CODE_SUFFIXES = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".kt", ".rb", ".php", ".cs",
    ".c", ".cc", ".cpp", ".h", ".hpp", ".swift", ".scala", ".sh", ".ps1", ".sql", ".vue", ".svelte", ".dart",
}


# --- slicing the timeline ---------------------------------------------------------

def this_turn(events: list[dict]) -> list[dict]:
    """Events since the last prompt (the whole list if there was none)."""
    for i in range(len(events) - 1, -1, -1):
        if events[i].get("event") == "prompt":
            return events[i + 1:]
    return list(events)


def _key(ev: dict) -> str:
    """Test runs compare by their test command, so `cd x && pytest` and `pytest` are one run."""
    return ev.get("test_cmd") or ev.get("target_untrusted") or ""


def _tools(events: list[dict]) -> list[dict]:
    return [e for e in events if e.get("event") == "tool"]


def _edited(events: list[dict]) -> list[str]:
    out: list[str] = []
    for e in _tools(events):
        if e.get("ok"):
            out.extend(f for f in e.get("files", ()) if f not in out)
    return out


def _is_code(path: str) -> bool:
    return PurePosixPath(path).suffix.lower() in CODE_SUFFIXES


def _area(path: str) -> str:
    parts = PurePosixPath(path).parts
    return parts[0] if len(parts) > 1 else "(project root)"


def _add(state: dict, out: list, session: str | None, **kw) -> None:
    item = S.add_insight(state, session=session, **kw)
    if item:
        out.append(item)


# --- live checks ------------------------------------------------------------------

def live_checks(state: dict, events: list[dict], ev: dict) -> list[dict]:
    out: list[dict] = []
    sid = ev.get("session")
    if ev.get("event") == "tool" and not ev.get("ok") and ev.get("target_untrusted"):
        _failing_streak(state, events, ev, sid, out)
    if ev.get("event") == "tool" and ev.get("ok") and ev.get("files"):
        _edit_loop(state, events, ev, sid, out)
    if ev.get("event") == "compact":
        _context_pressure(state, events, sid, out)
    return out


def _failing_streak(state: dict, events: list[dict], ev: dict, sid, out: list) -> None:
    target, streak = _key(ev), 0
    for e in reversed(_tools(events)):
        if _key(e) != target:
            continue
        if e.get("ok"):
            break
        streak += 1
    if streak in STREAK_AT:
        label = "Tests" if ev.get("test") else "The command"
        _add(state, out, sid, rule="failing-streak", level="warn",
             message=f"{label} `{target}` failed {streak} times in a row. Repeating the same attempt rarely helps; "
                     "the failure may need a different approach.",
             evidence=[ev.get("detail_untrusted") or ""])


def _edit_loop(state: dict, events: list[dict], ev: dict, sid, out: list) -> None:
    turn = this_turn(events)
    for path in ev["files"]:
        count = 0
        for e in reversed(_tools(turn)):
            if e.get("test"):
                break  # a test run resets the loop: the agent checked its work
            if e.get("ok") and path in e.get("files", ()):
                count += 1
        if count in EDIT_LOOP_AT:
            _add(state, out, sid, rule="edit-loop", level="warn",
                 message=f"{path} was edited {count} times this turn without a test run in between.",
                 evidence=[path])


def _context_pressure(state: dict, events: list[dict], sid, out: list) -> None:
    n = sum(1 for e in events if e.get("event") == "compact")
    if n in COMPACTIONS_AT:
        _add(state, out, sid, rule="context-pressure", level="warn",
             message=f"The conversation was compacted {n} times this session. Each compaction drops detail; "
                     "splitting the work into separate sessions keeps more of it.")


# --- end-of-turn checks -------------------------------------------------------------

def turn_checks(state: dict, events: list[dict], session: str | None) -> list[dict]:
    out: list[dict] = []
    turn = this_turn(events)
    if not turn:
        return out
    _untested_change(state, turn, session, out)
    _scope_drift(state, turn, session, out)
    _big_diff(state, turn, session, out)
    _guard_summary(state, turn, session, out)
    return out


def _untested_change(state: dict, turn: list[dict], sid, out: list) -> None:
    if not state["activity"]["tests"]["runs"]:
        return  # no test command has ever run here: don't nag projects without tests
    tools = _tools(turn)
    last_edit = max((i for i, e in enumerate(tools) if e.get("ok") and any(_is_code(f) for f in e.get("files", ()))),
                    default=None)
    if last_edit is None or any(e.get("test") for e in tools[last_edit + 1:]):
        return
    code = [f for f in _edited(turn) if _is_code(f)]
    _add(state, out, sid, rule="untested-change", level="info",
         message=f"{len(code)} source file{'s' if len(code) != 1 else ''} changed this turn and the tests "
                 "weren't run afterwards.", evidence=code[:10])


def _scope_drift(state: dict, turn: list[dict], sid, out: list) -> None:
    active = [f for f in state["features"] if f["status"] == "in_progress" and f["files"]]
    if not active:
        return
    areas = {_area(p) for f in active for p in f["files"]}
    drift = [p for p in _edited(turn) if _is_code(p) and _area(p) not in areas]
    if drift:
        ids = ", ".join(f["id"] for f in active[:3])
        _add(state, out, sid, rule="scope-drift", level="info",
             message=f"Code changed outside the areas of the feature in progress ({ids} covers "
                     f"{', '.join(sorted(areas))}). Check these changes belong to the task.",
             evidence=drift[:10])


def _big_diff(state: dict, turn: list[dict], sid, out: list) -> None:
    tools = [e for e in _tools(turn) if e.get("ok") and e.get("lines")]
    lines = sum(int(e["lines"]) for e in tools)
    if lines < BIG_DIFF_INFO:
        return
    files = _edited(turn)
    _add(state, out, sid, rule="big-diff", level="warn" if lines >= BIG_DIFF_WARN else "info",
         message=f"About {lines:,} lines changed this turn across {len(files)} file{'s' if len(files) != 1 else ''}. "
                 "Large changes are harder to review; consider checking them in smaller pieces.",
         evidence=files[:10])


def _guard_summary(state: dict, turn: list[dict], sid, out: list) -> None:
    hits = [e for e in turn if e.get("event") == "guard"]
    if not hits:
        return
    denied = sum(1 for e in hits if e.get("decision") == "deny")
    asked = len(hits) - denied
    parts = []
    if denied:
        parts.append(f"blocked {denied} risky action{'s' if denied != 1 else ''}")
    if asked:
        parts.append(f"asked for approval {asked} time{'s' if asked != 1 else ''}")
    rules = sorted({e.get("rule", "") for e in hits if e.get("rule")})
    _add(state, out, sid, rule="guard-hit", level="risk" if denied else "warn",
         message=f"The guard {' and '.join(parts)} this turn.", evidence=rules[:10])


# --- from the background rescan -------------------------------------------------------

def threat_insights(state: dict, fingerprints: list[str], session: str | None) -> list[dict]:
    out: list[dict] = []
    by_fp = {t["fingerprint"]: t for t in state["threats"]}
    for fp in fingerprints:
        t = by_fp.get(fp)
        if not t:
            continue
        loc = f"{t['file']}:{t['line']}" if t["line"] else t["file"]
        _add(state, out, session, rule="threat-opened", level="risk" if t["severity"] in ("critical", "high") else "warn",
             message=f"New {t['severity']} threat in code changed this turn: {t['title_untrusted']} ({loc}).",
             evidence=[t["rule_id"]])
    return out
