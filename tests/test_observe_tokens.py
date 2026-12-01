"""0.3.0: token usage per turn, session and feature, and linking fix edits to the failure they fixed."""

import json

import pytest

from observe import capture as C
from observe import state as S
from observe import tokens as T


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for var in ("CLAUDE_PROJECT_DIR", "CYBERPLUG_OBSERVE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("CYBERPLUG_OBSERVE_DASHBOARD", "off")


def assistant(msg_id, inp=10, out=5, cw=100, cr=1000):
    return json.dumps({"type": "assistant", "message": {"id": msg_id, "role": "assistant", "content": [{"type": "text", "text": "secret words"}],
                       "usage": {"input_tokens": inp, "output_tokens": out, "cache_creation_input_tokens": cw, "cache_read_input_tokens": cr}}})


def user_line():
    return json.dumps({"type": "user", "message": {"role": "user", "content": "hi", "usage": {"input_tokens": 999}}})


# --- the reader -------------------------------------------------------------------

def test_counts_each_message_once_and_skips_non_assistant(tmp_path):
    f = tmp_path / "t.jsonl"
    f.write_text("\n".join([user_line(), assistant("m1"), assistant("m1", out=7), assistant("m2", inp=1, out=1, cw=0, cr=0)]) + "\n")
    used, off = T.read_usage(f, 0)
    assert used == {"input": 11, "cache_write": 100, "cache_read": 1000, "output": 8}  # m1 once, with its larger output
    assert off == f.stat().st_size and T.total(used) == 1119


def test_resumes_from_offset_and_leaves_a_partial_line(tmp_path):
    f = tmp_path / "t.jsonl"
    f.write_text(assistant("m1") + "\n")
    _, off = T.read_usage(f, 0)
    with open(f, "a") as fh:
        fh.write(assistant("m2", inp=3) + "\n" + assistant("m3")[:40])  # m3 still being written
    used, off2 = T.read_usage(f, off)
    assert used["input"] == 3 and off2 < f.stat().st_size


def test_shrunk_or_missing_file(tmp_path):
    f = tmp_path / "t.jsonl"
    f.write_text(assistant("m1") + "\n")
    used, off = T.read_usage(f, 10_000)  # offset past the end: the file was replaced
    assert used["input"] == 10 and off == f.stat().st_size
    assert T.read_usage(tmp_path / "nope.jsonl", 5) == (T.zero(), 5)
    assert T.read_usage(None) == (T.zero(), 0)


# --- through the hooks ------------------------------------------------------------

def hook(root, name, **kw):
    return C.handle({"hook_event_name": name, "session_id": "s1", "cwd": str(root), **kw})


def test_turn_tokens_go_to_session_event_and_active_features(tmp_path):
    tr = tmp_path / "main.jsonl"
    tr.write_text(assistant("m1") + "\n")
    S.update(tmp_path, lambda st: (S.upsert_feature(st, title="Active"), S.upsert_feature(st, title="Later", status="planned")))
    hook(tmp_path, "UserPromptSubmit", prompt="go")
    ev = hook(tmp_path, "Stop", stop_hook_active=False, transcript_path=str(tr))
    assert T.total(ev["tokens"]) == 1115
    st = S.load(tmp_path)
    assert T.total(S.get_session(st, "s1")["tokens"]) == 1115
    feats = {f["title_untrusted"]: f for f in st["features"]}
    assert T.total(feats["Active"]["tokens"]) == 1115 and "tokens" not in feats["Later"]

    # next turn: only the new message counts, and a feature finished during the turn is charged too
    with open(tr, "a") as fh:
        fh.write(assistant("m2", inp=1, out=1, cw=0, cr=0) + "\n")
    hook(tmp_path, "UserPromptSubmit", prompt="finish it")
    S.update(tmp_path, lambda st: S.upsert_feature(st, title="Later", status="done"))
    ev = hook(tmp_path, "Stop", stop_hook_active=False, transcript_path=str(tr))
    assert T.total(ev["tokens"]) == 2
    st = S.load(tmp_path)
    assert T.total(S.get_session(st, "s1")["tokens"]) == 1117
    feats = {f["title_untrusted"]: f for f in st["features"]}
    assert T.total(feats["Later"]["tokens"]) == 2


def test_subagent_tokens_count_once_for_the_session(tmp_path):
    main, sub = tmp_path / "main.jsonl", tmp_path / "agent.jsonl"
    main.write_text(assistant("m1", inp=1, out=1, cw=0, cr=0) + "\n")
    sub.write_text(assistant("a1", inp=50, out=50, cw=0, cr=0) + "\n")
    hook(tmp_path, "UserPromptSubmit", prompt="explore")
    hook(tmp_path, "SubagentStop", agent_id="a", agent_type="Explore", stop_hook_active=False, agent_transcript_path=str(sub))
    ev = hook(tmp_path, "Stop", stop_hook_active=False, transcript_path=str(main))
    assert T.total(ev["tokens"]) == 102  # the turn includes its subagent
    assert T.total(S.get_session(S.load(tmp_path), "s1")["tokens"]) == 102  # not 202


def test_no_transcript_text_is_stored(tmp_path):
    tr = tmp_path / "main.jsonl"
    tr.write_text(assistant("m1") + "\n")
    hook(tmp_path, "UserPromptSubmit", prompt="go")
    hook(tmp_path, "Stop", stop_hook_active=False, transcript_path=str(tr))
    stored = "".join(p.read_text(encoding="utf-8") for p in (tmp_path / ".cyberplug").rglob("*") if p.is_file())
    assert "secret words" not in stored


# --- fix edits are linked to the failure they fixed ---------------------------------

def bash(root, n, ok):
    if ok:
        return hook(root, "PostToolUse", tool_name="Bash", tool_use_id=f"t{n}", tool_input={"command": "pytest -q"},
                    tool_response={"stdout": "3 passed", "stderr": "", "interrupted": False})
    return hook(root, "PostToolUseFailure", tool_name="Bash", tool_use_id=f"t{n}", tool_input={"command": "pytest -q"},
                error="Exit code 1\nFAILED tests/test_cart.py::test_total")


def edit(root, n, path):
    hook(root, "PostToolUse", tool_name="Edit", tool_use_id=f"e{n}", tool_input={"file_path": str(root / path)}, tool_response={})


def test_regression_fix_records_the_files_that_fixed_it(tmp_path):
    bash(tmp_path, 1, True)
    edit(tmp_path, 1, "app/unrelated.py")   # before the failure: not part of the fix
    bash(tmp_path, 2, False)
    edit(tmp_path, 2, "app/cart.py")
    edit(tmp_path, 3, "tests/test_cart.py")
    bash(tmp_path, 3, True)
    [b] = S.load(tmp_path)["bugs"]
    assert b["status"] == "fixed" and b["files"] == ["app/cart.py", "tests/test_cart.py"]
    assert "after changes to app/cart.py, tests/test_cart.py" in b["fix_untrusted"]
