"""The observe state: one JSON document per project, validated against observe/schema.json.

Layout: <project>/.cyberplug/observe/observe.json (git-ignored with the rest of .cyberplug/).

Writers (capture hooks, MCP tools, analyzer) go through `update(root, fn)`, which takes a
file lock, loads, applies `fn`, validates and replaces the file atomically. Mutators below
are pure functions over the state dict and take `ts` so tests are deterministic.

Every free-text value is sanitized on the way in (secrets redacted, hidden characters made
visible, length capped) and stored in a field ending in `_untrusted`: prompts, agent-written
titles and notes can all carry injected instructions.

Stdlib only: imported by hooks that run outside the plugin venv.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Callable, Iterable, TypeVar

from scanner.sanitize import sanitize_snippet

from . import SCHEMA_VERSION
from .validate import errors as schema_errors
from .validate import validate

STATE_DIR = ".cyberplug"
OBSERVE_DIR = "observe"
STATE_FILE = "observe.json"
LOCK_FILE = "observe.lock"

SHORT_TEXT = 240
LONG_TEXT = 1200
_TRUNC_SUFFIX = len("…[truncated]")

MAX_SESSIONS = 100
MAX_PROMPTS = 50
MAX_HISTORY = 50
MAX_INSIGHTS = 500
MAX_FILES_TOUCHED = 2000
MAX_FILES_PER_ITEM = 100
INSIGHT_DEDUP_WINDOW = 20
LOCK_STALE_SECONDS = 30

FEATURE_STATUSES = ("planned", "in_progress", "done", "blocked", "dropped")
BUG_STATUSES = ("found", "fixing", "fixed", "wontfix")
BUG_SEVERITIES = ("critical", "high", "medium", "low")
THREAT_SEVERITIES = ("critical", "high", "medium", "low", "info")
INSIGHT_LEVELS = ("info", "warn", "risk")

T = TypeVar("T")


class NewerSchemaError(RuntimeError):
    """The file on disk was written by a newer plugin version; we refuse to overwrite it."""


class LockTimeout(TimeoutError):
    pass


# --- time and text --------------------------------------------------------------

def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def clean(text: str | None, limit: int = SHORT_TEXT, *, one_line: bool = True) -> str:
    """Sanitize untrusted text so the result always fits `limit` characters."""
    if not text:
        return ""
    text = str(text)
    if one_line:
        text = " ".join(text.split())
    return sanitize_snippet(text, limit=limit - _TRUNC_SUFFIX)


def clean_path(path: str, root: str | None = None) -> str:
    """Project-relative posix path when under `root`, else the path as given; sanitized."""
    p = str(path).replace("\\", "/")
    if root:
        r = str(root).replace("\\", "/").rstrip("/")
        if p.lower().startswith(r.lower() + "/"):
            p = p[len(r) + 1:]
    p = str(PurePosixPath(p)) if p else ""
    return clean(p, 512)


def _clean_files(files: Iterable[str], root: str | None) -> list[str]:
    out: list[str] = []
    for f in files or ():
        p = clean_path(f, root)
        if p and p not in out:
            out.append(p)
    return out[:MAX_FILES_PER_ITEM]


def _norm_title(text: str) -> str:
    return re.sub(r"\W+", " ", text.lower()).strip()


# --- paths, load, save, update --------------------------------------------------

def observe_dir(root: str | Path, create: bool = True) -> Path:
    base = Path(root) / STATE_DIR
    d = base / OBSERVE_DIR
    if create:
        d.mkdir(parents=True, exist_ok=True)
        ignore = base / ".gitignore"
        if not ignore.exists():
            ignore.write_text("# cyber-plug state; never commit\n*\n", encoding="utf-8")
    return d


def state_path(root: str | Path) -> Path:
    return Path(root) / STATE_DIR / OBSERVE_DIR / STATE_FILE


def empty_state(project: str, ts: str | None = None) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "project": clean(project, 1024),
        "generated_at": ts or now(),
        "sessions": [],
        "features": [],
        "bugs": [],
        "threats": [],
        "insights": [],
        "activity": {
            "files_touched": {},
            "tools": {},
            "commands": {"run": 0, "failed": 0},
            "tests": {"runs": 0, "passed": 0, "failed": 0, "last_status": None, "last_at": None},
        },
        "counters": {"feature": 0, "bug": 0, "insight": 0},
    }


def _set_aside(path: Path, why: str) -> None:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    try:
        os.replace(path, path.with_name(f"observe.{why}-{stamp}.json"))
    except OSError:
        pass


# --- integrity: a state file this machine did not write is never trusted ---------
# The state lives inside the project, so a repository could ship a crafted one (fake progress,
# or text aimed at the model through the SessionStart summary). Every save is signed with a
# key kept in the user's home; load() sets aside any file whose signature doesn't match.

def _key_dir() -> Path:
    return Path(os.environ.get("CYBERPLUG_HOME") or (Path.home() / ".cyberplug"))


def _key() -> bytes:
    path = _key_dir() / "observe.key"
    try:
        key = bytes.fromhex(path.read_text(encoding="ascii").strip())
        if len(key) == 32:
            return key
    except (OSError, ValueError):
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    key = os.urandom(32)
    try:  # create-only: if another process won the race, use its key
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(key.hex())
        return key
    except FileExistsError:
        time.sleep(0.05)
        return bytes.fromhex(path.read_text(encoding="ascii").strip())


def _signature(state: dict) -> str:
    body = {k: v for k, v in state.items() if k != "integrity"}
    canonical = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hmac.new(_key(), canonical, hashlib.sha256).hexdigest()


def is_trusted(state: dict) -> bool:
    sig = state.get("integrity")
    return isinstance(sig, str) and hmac.compare_digest(sig, _signature(state))


def load(root: str | Path) -> dict:
    """Current state, or a fresh one. A corrupt, invalid or foreign file is moved aside, never lost."""
    root = Path(root).resolve()
    path = state_path(root)
    if not path.is_file():
        return empty_state(str(root))
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        _set_aside(path, "unreadable")
        return empty_state(str(root))
    version = data.get("schema_version") if isinstance(data, dict) else None
    if isinstance(version, int) and version > SCHEMA_VERSION:
        raise NewerSchemaError(f"{path} has schema_version {version}; this plugin understands {SCHEMA_VERSION}")
    if schema_errors(data):
        _set_aside(path, "invalid")
        return empty_state(str(root))
    if not is_trusted(data):
        _set_aside(path, "foreign")
        return empty_state(str(root))
    return data


def save(root: str | Path, state: dict) -> Path:
    state["generated_at"] = now()
    state.pop("integrity", None)
    validate(state)  # a failure here is a bug in a mutator: surface it, don't write garbage
    state["integrity"] = _signature(state)
    path = observe_dir(Path(root).resolve()) / STATE_FILE
    tmp = path.with_name(f"{STATE_FILE}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=1), encoding="utf-8")
    for attempt in range(10):  # Windows: a reader holding the file makes replace fail briefly
        try:
            os.replace(tmp, path)
            return path
        except PermissionError:
            if attempt == 9:
                tmp.unlink(missing_ok=True)
                raise
            time.sleep(0.02)
    return path


class _Lock:
    def __init__(self, path: Path, timeout: float):
        self.path, self.timeout = path, timeout

    def __enter__(self):
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(fd, f"{os.getpid()} {time.time()}".encode())
                os.close(fd)
                return self
            except (FileExistsError, PermissionError):
                # Windows reports PermissionError while another holder is deleting the lock file.
                try:
                    if time.time() - self.path.stat().st_mtime > LOCK_STALE_SECONDS:
                        self.path.unlink(missing_ok=True)
                        continue
                except OSError:
                    pass
                if time.monotonic() > deadline:
                    raise LockTimeout(f"could not lock {self.path}")
                time.sleep(0.01)

    def __exit__(self, *exc):
        self.path.unlink(missing_ok=True)


def update(root: str | Path, fn: Callable[[dict], T], timeout: float = 5.0) -> T:
    """Load, apply `fn(state)` and save under an exclusive lock. Returns fn's result."""
    root = Path(root).resolve()
    with _Lock(observe_dir(root) / LOCK_FILE, timeout):
        state = load(root)
        result = fn(state)
        save(root, state)
        return result


# --- sessions and activity ------------------------------------------------------

def get_session(state: dict, session_id: str) -> dict | None:
    return next((s for s in state["sessions"] if s["id"] == session_id), None)


def start_session(state: dict, session_id: str, *, source: str = "startup", model: str | None = None,
                  ts: str | None = None) -> dict:
    ts = ts or now()
    sid = clean(session_id, 128)
    s = get_session(state, sid)
    if s is None:
        s = {"id": sid, "started_at": ts, "ended_at": None, "source": clean(source, 32),
             "model": clean(model, 128) or None, "turns": 0, "tool_calls": 0, "tool_failures": 0,
             "compactions": 0, "prompts": []}
        state["sessions"].append(s)
        del state["sessions"][:-MAX_SESSIONS]
    else:  # resume / clear / compact re-enter an existing session
        s["ended_at"] = None
        s.pop("end_reason", None)
        if model:
            s["model"] = clean(model, 128)
    return s


def _session(state: dict, session_id: str | None, ts: str) -> dict | None:
    if not session_id:
        return None
    return get_session(state, clean(session_id, 128)) or start_session(state, session_id, source="unknown", ts=ts)


def end_session(state: dict, session_id: str, reason: str = "other", ts: str | None = None) -> None:
    ts = ts or now()
    s = _session(state, session_id, ts)
    s["ended_at"] = ts
    s["end_reason"] = clean(reason, 32)


def record_prompt(state: dict, session_id: str, text: str, ts: str | None = None) -> None:
    ts = ts or now()
    s = _session(state, session_id, ts)
    s["turns"] += 1
    s["prompts"].append({"ts": ts, "text_untrusted": clean(text)})
    del s["prompts"][:-MAX_PROMPTS]


def record_tool_call(state: dict, session_id: str | None, tool: str, *, failed: bool = False,
                     files: Iterable[str] = (), command: bool = False, test_status: str | None = None,
                     ts: str | None = None) -> None:
    """Count one finished tool call. `test_status` is 'pass'/'fail' when the call was a test run."""
    ts = ts or now()
    s = _session(state, session_id, ts)
    if s is not None:
        s["tool_calls"] += 1
        s["tool_failures"] += int(failed)
    act = state["activity"]
    name = clean(tool, 64) or "unknown"
    act["tools"][name] = act["tools"].get(name, 0) + 1
    for f in _clean_files(files, state["project"]):
        if f in act["files_touched"] or len(act["files_touched"]) < MAX_FILES_TOUCHED:
            act["files_touched"][f] = act["files_touched"].get(f, 0) + 1
    if command:
        act["commands"]["run"] += 1
        act["commands"]["failed"] += int(failed)
    if test_status in ("pass", "fail"):
        t = act["tests"]
        t["runs"] += 1
        t["passed" if test_status == "pass" else "failed"] += 1
        t["last_status"], t["last_at"] = test_status, ts


def record_compaction(state: dict, session_id: str, ts: str | None = None) -> None:
    _session(state, session_id, ts or now())["compactions"] += 1


def _add_tokens(target: dict, tokens: dict) -> None:
    from .tokens import add  # local: keeps the module's import list unchanged for the hooks

    target["tokens"] = add(target.get("tokens"), tokens)


def record_subagent_tokens(state: dict, session_id: str, tokens: dict, ts: str | None = None) -> None:
    """A subagent's whole transcript, added to the session it ran in."""
    _add_tokens(_session(state, session_id, ts or now()), tokens)


def record_turn_tokens(state: dict, session_id: str, main: dict, *, offset: int, turn_started: str | None,
                       subagents: dict | None = None, ts: str | None = None) -> None:
    """One turn's usage. The main transcript's part goes to the session (subagents were added when
    they finished); the whole turn goes to every feature that was in progress or changed this turn,
    so a feature's figure reads as tokens spent while it was being worked on."""
    from .tokens import add, total

    ts = ts or now()
    s = _session(state, session_id, ts)
    _add_tokens(s, main)
    s["transcript_offset"] = max(int(offset), 0)
    turn = add(main, subagents)
    if not total(turn):
        return
    for f in state["features"]:
        touched = turn_started is not None and any(h["ts"] >= turn_started and h["status"] != "planned"
                                                   for h in f["history"])  # planning is not working on it
        if f["status"] == "in_progress" or touched:
            _add_tokens(f, turn)


# --- ledger: features and bugs --------------------------------------------------

def _history(item: dict, status: str, session: str | None, ts: str, note: str | None = None) -> None:
    entry = {"ts": ts, "status": status, "session": clean(session, 128) or None}
    if note:
        entry["note_untrusted"] = clean(note)
    h = item["history"]
    h.append(entry)
    if len(h) > MAX_HISTORY:  # keep the creation entry and the most recent ones
        del h[1:len(h) - MAX_HISTORY + 1]


def _find(items: list[dict], item_id: str | None, title: str | None) -> dict | None:
    if item_id:
        for it in items:
            if it["id"] == item_id:
                return it
        raise KeyError(f"no item with id {item_id!r}")
    if title:
        key = _norm_title(clean(title))
        for it in items:
            if _norm_title(it["title_untrusted"]) == key:
                return it
    return None


def _check_choice(value: str, allowed: tuple, what: str) -> None:
    if value not in allowed:
        raise ValueError(f"{what} must be one of {', '.join(allowed)}; got {value!r}")


def upsert_feature(state: dict, *, title: str | None = None, status: str = "in_progress",
                   feature_id: str | None = None, source: str = "reported", files: Iterable[str] = (),
                   notes: str | None = None, session: str | None = None, ts: str | None = None) -> dict:
    """Create or update a feature. Matched by id, else by normalized title, so repeats don't duplicate."""
    _check_choice(status, FEATURE_STATUSES, "status")
    _check_choice(source, ("reported", "inferred"), "source")
    ts = ts or now()
    item = _find(state["features"], feature_id, title)
    if item is None:
        if not title or not clean(title):
            raise ValueError("a new feature needs a title")
        state["counters"]["feature"] += 1
        item = {"id": f"F-{state['counters']['feature']}", "title_untrusted": clean(title), "status": status,
                "source": source, "files": [], "notes_untrusted": "", "created_at": ts, "updated_at": ts,
                "history": []}
        state["features"].append(item)
        _history(item, status, session, ts)
    else:
        if item["source"] == "inferred" and source == "reported":
            item["source"] = "reported"  # the agent confirmed an inferred item
        if title and feature_id:
            item["title_untrusted"] = clean(title)
        if status != item["status"]:
            item["status"] = status
            _history(item, status, session, ts)
        item["updated_at"] = ts
    _merge_common(item, files, state["project"])
    if notes:
        item["notes_untrusted"] = clean(notes, LONG_TEXT, one_line=False)
    return item


def upsert_bug(state: dict, *, title: str | None = None, status: str = "found", severity: str | None = None,
               bug_id: str | None = None, source: str = "reported", cause: str | None = None,
               fix: str | None = None, files: Iterable[str] = (), session: str | None = None,
               ts: str | None = None) -> dict:
    _check_choice(status, BUG_STATUSES, "status")
    _check_choice(source, ("reported", "inferred"), "source")
    if severity is not None:
        _check_choice(severity, BUG_SEVERITIES, "severity")
    ts = ts or now()
    item = _find(state["bugs"], bug_id, title)
    if item is None:
        if not title or not clean(title):
            raise ValueError("a new bug needs a title")
        state["counters"]["bug"] += 1
        item = {"id": f"B-{state['counters']['bug']}", "title_untrusted": clean(title),
                "severity": severity or "medium", "status": status, "source": source, "cause_untrusted": "",
                "fix_untrusted": "", "files": [], "created_at": ts, "updated_at": ts, "history": []}
        state["bugs"].append(item)
        _history(item, status, session, ts)
    else:
        if item["source"] == "inferred" and source == "reported":
            item["source"] = "reported"
        if title and bug_id:
            item["title_untrusted"] = clean(title)
        if severity:
            item["severity"] = severity
        if status != item["status"]:
            item["status"] = status
            _history(item, status, session, ts)
        item["updated_at"] = ts
    _merge_common(item, files, state["project"])
    if cause:
        item["cause_untrusted"] = clean(cause, LONG_TEXT, one_line=False)
    if fix:
        item["fix_untrusted"] = clean(fix, LONG_TEXT, one_line=False)
    return item


def _merge_common(item: dict, files: Iterable[str], root: str) -> None:
    merged = item["files"] + [f for f in _clean_files(files, root) if f not in item["files"]]
    item["files"] = merged[:MAX_FILES_PER_ITEM]


# --- threats --------------------------------------------------------------------

def threat_fingerprint(rule_id: str, file: str, anchor: str) -> str:
    """Line-independent identity: the same issue keeps its fingerprint when code above it moves."""
    raw = f"{rule_id}|{file}|{' '.join((anchor or '').split())}"
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]


def _threat(state: dict, fp: str) -> dict | None:
    return next((t for t in state["threats"] if t["fingerprint"] == fp), None)


def sync_threats(state: dict, findings: Iterable[dict], *, scope_files: Iterable[str] | None = None,
                 scope_categories: Iterable[str] | None = None, session: str | None = None,
                 ts: str | None = None) -> dict[str, list[str]]:
    """Merge one static scan into the threat history.

    `findings` are scanner Finding dicts. Open threats missing from this scan become `fixed`,
    but only inside `scope_files` and `scope_categories` when given: an incremental or
    category-limited scan can't vouch for anything it didn't look at.
    Returns the fingerprints that were opened, reopened and fixed.
    """
    ts = ts or now()
    sid = clean(session, 128) or None
    current: dict[str, dict] = {}
    for f in findings:
        file = clean_path(f.get("file", ""))
        fp = threat_fingerprint(f["rule_id"], file, f.get("snippet") or f.get("title", ""))
        current.setdefault(fp, {**f, "file": file})

    changes: dict[str, list[str]] = {"opened": [], "reopened": [], "fixed": []}
    for fp, f in current.items():
        sev = f.get("severity", "medium")
        sev = sev if sev in THREAT_SEVERITIES else "medium"
        t = _threat(state, fp)
        if t is None:
            t = {"fingerprint": fp, "rule_id": clean(f["rule_id"], 64), "title_untrusted": clean(f.get("title")),
                 "severity": sev, "category": clean(f.get("category", ""), 32), "file": f["file"],
                 "line": max(int(f.get("line") or 0), 0), "origin": "static", "state": "open", "opened_at": ts,
                 "updated_at": ts, "fixed_at": None, "opened_session": sid, "fixed_session": None,
                 "seen_count": 1, "history": []}
            state["threats"].append(t)
            _history(t, "open", sid, ts)
            changes["opened"].append(fp)
            continue
        t["line"], t["severity"], t["updated_at"] = max(int(f.get("line") or 0), 0), sev, ts
        t["seen_count"] += 1
        if t["state"] == "fixed":
            t["state"], t["fixed_at"], t["fixed_session"] = "open", None, None
            _history(t, "reopened", sid, ts)
            changes["reopened"].append(fp)

    scope = None if scope_files is None else {clean_path(p, state["project"]) for p in scope_files}
    cats = None if scope_categories is None else set(scope_categories)
    for t in state["threats"]:
        if t["origin"] != "static" or t["fingerprint"] in current or t["state"] not in ("open", "accepted"):
            continue
        if scope is not None and t["file"] not in scope:
            continue
        if cats is not None and t["category"] not in cats:
            continue
        t["state"], t["fixed_at"], t["fixed_session"], t["updated_at"] = "fixed", ts, sid, ts
        _history(t, "fixed", sid, ts)
        changes["fixed"].append(t["fingerprint"])
    return changes


def record_runtime_threat(state: dict, *, rule_id: str, title: str, severity: str, target: str,
                          blocked: bool, session: str | None = None, ts: str | None = None) -> dict:
    """A guard decision. Blocked actions are recorded as `blocked`; warnings stay `open` until accepted."""
    ts = ts or now()
    sid = clean(session, 128) or None
    sev = severity if severity in THREAT_SEVERITIES else "medium"
    target_c = clean(target, 512)
    fp = threat_fingerprint(rule_id, target_c, title)
    status = "blocked" if blocked else "open"
    t = _threat(state, fp)
    if t is None:
        t = {"fingerprint": fp, "rule_id": clean(rule_id, 64), "title_untrusted": clean(title), "severity": sev,
             "category": "runtime", "file": target_c, "line": 0, "origin": "runtime", "state": status,
             "opened_at": ts, "updated_at": ts, "fixed_at": None, "opened_session": sid, "fixed_session": None,
             "seen_count": 1, "history": []}
        state["threats"].append(t)
        _history(t, status, sid, ts)
    else:
        t["seen_count"] += 1
        t["updated_at"] = ts
        if t["state"] != status and t["state"] != "accepted":
            t["state"] = status
            _history(t, status, sid, ts)
    return t


def accept_threat(state: dict, fingerprint: str, *, note: str | None = None, session: str | None = None,
                  ts: str | None = None) -> dict:
    t = _threat(state, fingerprint)
    if t is None:
        raise KeyError(f"no threat with fingerprint {fingerprint!r}")
    ts = ts or now()
    t["state"], t["updated_at"] = "accepted", ts
    _history(t, "accepted", session, ts, note)
    return t


# --- insights -------------------------------------------------------------------

def add_insight(state: dict, *, rule: str, level: str, message: str, evidence: Iterable[str] = (),
                session: str | None = None, ts: str | None = None) -> dict | None:
    """Append an insight unless the same rule+message is already among the recent ones."""
    _check_choice(level, INSIGHT_LEVELS, "level")
    msg = clean(message, LONG_TEXT)
    rule_c = clean(rule, 64)
    for recent in state["insights"][-INSIGHT_DEDUP_WINDOW:]:
        if recent["rule"] == rule_c and recent["message_untrusted"] == msg:
            return None
    state["counters"]["insight"] += 1
    item = {"id": f"I-{state['counters']['insight']}", "ts": ts or now(), "rule": rule_c, "level": level,
            "message_untrusted": msg, "evidence_untrusted": [clean(e) for e in list(evidence)[:20]],
            "session": clean(session, 128) or None}
    state["insights"].append(item)
    del state["insights"][:-MAX_INSIGHTS]
    return item
