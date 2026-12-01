"""Renders the observe state (plus recent session timelines) into one offline HTML page.

Same safety model as the security dashboard: the data is base64-encoded into a placeholder
in observe.html and decoded client-side, so recorded text (prompts, commands, agent-written
titles) is never parsed as HTML or script. The page inserts it with textContent only.
Stdlib only.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

from observe import SCHEMA_VERSION
from observe import capture as C
from observe import state as S

TEMPLATE = Path(__file__).with_name("observe.html")
PLACEHOLDER = "__CYBERPLUG_OBSERVE_B64__"
DASHBOARD_FILE = "dashboard.html"
TIMELINE_SESSIONS = 5
MAX_EVENTS_PER_SESSION = 600


def build_payload(root: str | Path, state: dict | None = None, *, sessions: int = TIMELINE_SESSIONS,
                  max_events: int = MAX_EVENTS_PER_SESSION) -> dict:
    """Everything the page needs: the state, the recent timelines, and where the security report is."""
    root = Path(root).resolve()
    st = state if state is not None else S.load(root)
    timelines, truncated = {}, {}
    for s in st["sessions"][-sessions:]:
        events = C.read_events(root, s["id"])
        timelines[s["id"]] = events[-max_events:]
        truncated[s["id"]] = len(events) > max_events
    security = root / S.STATE_DIR / "dashboard.html"
    return {
        "schema_version": SCHEMA_VERSION,
        "rendered_at": S.now(),
        "state": st,
        "timelines": timelines,
        "timeline_truncated": truncated,
        "security_report": "../dashboard.html" if security.is_file() else None,
    }


def render(payload: dict) -> str:
    data = base64.b64encode(json.dumps(payload, ensure_ascii=False).encode("utf-8")).decode("ascii")
    return TEMPLATE.read_text(encoding="utf-8").replace(PLACEHOLDER, data)


def default_path(root: str | Path) -> Path:
    return S.observe_dir(Path(root).resolve()) / DASHBOARD_FILE


def write(root: str | Path, out: str | Path | None = None, **kw) -> Path:
    path = Path(out) if out else default_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render(build_payload(root, **kw)), encoding="utf-8")
    return path
