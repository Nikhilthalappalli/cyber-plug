"""P5: live analysis rules, driven through the real capture path where possible."""

import json

import pytest

from observe import analyzer as A
from observe import capture as C
from observe import state as S


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for var in ("CLAUDE_PROJECT_DIR", "CYBERPLUG_OBSERVE", "CYBERPLUG_OBSERVE_ANALYSIS"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("CYBERPLUG_OBSERVE_DASHBOARD", "off")


class Session:
    def __init__(self, root, sid="s1"):
        self.root, self.sid, self.n = root, sid, 0

    def send(self, event, **kw):
        self.n += 1
        return C.handle({"hook_event_name": event, "session_id": self.sid, "cwd": str(self.root), **kw})

    def prompt(self, text="do it"):
        return self.send("UserPromptSubmit", prompt=text)

    def bash(self, command, ok=True, out="ok"):
        if ok:
            return self.send("PostToolUse", tool_name="Bash", tool_use_id=f"t{self.n}", tool_input={"command": command},
                             tool_response={"stdout": out, "stderr": "", "interrupted": False})
        return self.send("PostToolUseFailure", tool_name="Bash", tool_use_id=f"t{self.n}",
                         tool_input={"command": command}, error=f"Exit code 1\n{out}")

    def edit(self, path, old="a", new="b"):
        return self.send("PostToolUse", tool_name="Edit", tool_use_id=f"t{self.n}",
                         tool_input={"file_path": str(self.root / path), "old_string": old, "new_string": new},
                         tool_response={})

    def write(self, path, lines):
        return self.send("PostToolUse", tool_name="Write", tool_use_id=f"t{self.n}",
                         tool_input={"file_path": str(self.root / path), "content": "x\n" * lines}, tool_response={})

    def stop(self):
        return self.send("Stop", stop_hook_active=False)

    def insights(self, rule=None):
        items = S.load(self.root)["insights"]
        return [i for i in items if rule is None or i["rule"] == rule]


@pytest.fixture
def s(tmp_path):
    return Session(tmp_path)


# --- live checks --------------------------------------------------------------------

def test_failing_streak_fires_at_three_and_not_again_at_four(s):
    s.prompt()
    for _ in range(4):
        s.bash("make build", ok=False, out="error: missing header")
    [i] = s.insights("failing-streak")
    assert i["level"] == "warn" and "`make build` failed 3 times in a row" in i["message_untrusted"]
    assert "missing header" in i["evidence_untrusted"][0]


def test_success_resets_the_streak(s):
    s.prompt()
    s.bash("make build", ok=False)
    s.bash("make build", ok=False)
    s.bash("make build", ok=True)
    s.bash("make build", ok=False)
    s.bash("ls", ok=False)  # a different command doesn't count
    assert s.insights("failing-streak") == []


def test_failing_tests_are_named_as_tests(s):
    s.prompt()
    for _ in range(3):
        s.bash("pytest -q", ok=False, out="1 failed")
    assert s.insights("failing-streak")[0]["message_untrusted"].startswith("Tests `pytest -q`")


def test_edit_loop_and_test_run_reset(s):
    s.prompt()
    for _ in range(4):
        s.edit("app/a.py")
    s.bash("pytest -q", out="3 passed")  # checking the work resets the count
    for _ in range(4):
        s.edit("app/a.py")
    assert s.insights("edit-loop") == []
    s.edit("app/a.py")
    [i] = s.insights("edit-loop")
    assert i["message_untrusted"] == "app/a.py was edited 5 times this turn without a test run in between."


def test_edit_loop_counts_only_this_turn(s):
    s.prompt()
    for _ in range(3):
        s.edit("a.py")
    s.stop()
    s.prompt("next")
    for _ in range(3):
        s.edit("a.py")
    assert s.insights("edit-loop") == []


def test_context_pressure(s):
    s.prompt()
    s.send("PreCompact", trigger="auto", custom_instructions=None)
    assert s.insights("context-pressure") == []
    s.send("PreCompact", trigger="auto", custom_instructions=None)
    assert "compacted 2 times" in s.insights("context-pressure")[0]["message_untrusted"]


# --- end-of-turn checks -------------------------------------------------------------------

def test_untested_change_only_where_tests_exist(s):
    s.prompt()
    s.edit("app/a.py")
    s.stop()
    assert s.insights("untested-change") == []  # no test has ever run in this project
    s.prompt()
    s.bash("pytest -q", out="2 passed")
    s.edit("app/a.py")
    s.edit("README.md")
    s.stop()
    [i] = s.insights("untested-change")
    assert i["message_untrusted"].startswith("1 source file changed") and i["evidence_untrusted"] == ["app/a.py"]


def test_tested_change_is_quiet(s):
    s.prompt()
    s.edit("app/a.py")
    s.bash("pytest -q", out="2 passed")
    s.stop()
    assert s.insights("untested-change") == []


def test_scope_drift(s):
    S.update(s.root, lambda st: S.upsert_feature(st, title="Auth", files=["app/auth.py"]))
    s.prompt()
    s.edit("app/views.py")
    s.stop()
    assert s.insights("scope-drift") == []
    s.prompt()
    s.edit("billing/invoice.py")
    s.edit("docs/notes.md")  # not code
    s.stop()
    [i] = s.insights("scope-drift")
    assert "F-1 covers app" in i["message_untrusted"] and i["evidence_untrusted"] == ["billing/invoice.py"]


@pytest.mark.parametrize("lines, level", [(300, None), (500, "info"), (1200, "warn")])
def test_big_diff(s, lines, level):
    s.prompt()
    s.write("gen/big.py", lines)
    s.stop()
    found = s.insights("big-diff")
    assert (found[0]["level"] if found else None) == level


def test_line_counts_are_recorded_without_content(s):
    s.prompt()
    ev = s.edit("a.py", old="1\n2\n3", new="1\n2")
    assert ev["lines"] == 5
    text = C.events_path(s.root, "s1").read_text(encoding="utf-8")
    assert '"old_string"' not in text


def test_multiedit_line_count():
    assert C._lines_changed("MultiEdit", {"edits": [{"old_string": "a\nb", "new_string": "c"}, {"new_string": "d\ne"}]}) == 5


def test_guard_summary(s):
    s.prompt()
    p = {"session_id": "s1", "tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}
    C.record_guard(s.root, p, "deny", ["[destructive-command] deletes everything"])
    C.record_guard(s.root, {**p, "tool_input": {"command": "git push -f"}}, "ask", ["[force-push] rewrites history"])
    s.stop()
    [i] = s.insights("guard-hit")
    assert i["level"] == "risk" and i["message_untrusted"] == \
        "The guard blocked 1 risky action and asked for approval 1 time this turn."
    assert i["evidence_untrusted"] == ["destructive-command", "force-push"]


def test_analysis_opt_out(s, monkeypatch):
    monkeypatch.setenv("CYBERPLUG_OBSERVE_ANALYSIS", "off")
    s.prompt()
    for _ in range(3):
        s.bash("make", ok=False)
    assert s.insights() == []


# --- rescan feeds threat insights ----------------------------------------------------------

def test_threat_opened_insight_from_rescan(tmp_path):
    from observe.rescan import rescan

    (tmp_path / "calc.py").write_text("def calc(e):\n    return eval(e)\n", encoding="utf-8")
    rescan(tmp_path, ["calc.py"], "s1")
    [i] = [x for x in S.load(tmp_path)["insights"] if x["rule"] == "threat-opened"]
    assert i["level"] == "risk" and "calc.py:2" in i["message_untrusted"]


# --- plumbing ---------------------------------------------------------------------------

def test_this_turn_slices_after_last_prompt():
    ev = [{"event": "tool"}, {"event": "prompt"}, {"event": "tool", "n": 1}, {"event": "turn_end"}]
    assert A.this_turn(ev) == [{"event": "tool", "n": 1}, {"event": "turn_end"}]
    assert A.this_turn([{"event": "tool"}]) == [{"event": "tool"}]


def test_read_recent_events_reads_only_the_tail(tmp_path):
    path = C.events_path(tmp_path, "s1")
    lines = [json.dumps({"ts": "x", "event": "tool", "i": i, "pad": "p" * 200}) for i in range(500)]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    tail = C.read_recent_events(tmp_path, "s1", max_bytes=10_000)
    assert 0 < len(tail) < 60 and tail[-1]["i"] == 499
    assert [e["i"] for e in tail] == list(range(tail[0]["i"], 500))  # contiguous, the cut line dropped
