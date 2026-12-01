"""Renders a scan result into one self-contained, offline HTML dashboard."""

from __future__ import annotations

import base64
import json
from pathlib import Path

TEMPLATE = Path(__file__).parent / "template.html"
PLAYBOOKS = Path(__file__).resolve().parent.parent / "scanner" / "playbooks"
PLACEHOLDER = "__CYBERPLUG_DATA_B64__"


def load_playbooks(names: set[str]) -> dict[str, str]:
    out = {}
    for name in sorted(names):
        path = PLAYBOOKS / f"{name}.md"
        if path.is_file():
            out[name] = path.read_text(encoding="utf-8")
    return out


def render(result: dict) -> str:
    data = dict(result)
    data["playbooks"] = load_playbooks({f["playbook"] for f in result.get("findings", []) if f.get("playbook")})
    # Base64 keeps repository-derived text from ever being parsed as HTML/JS by the browser.
    payload = base64.b64encode(json.dumps(data, ensure_ascii=False).encode("utf-8")).decode("ascii")
    return TEMPLATE.read_text(encoding="utf-8").replace(PLACEHOLDER, payload)


def write(result: dict, out_path: str | Path) -> Path:
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render(result), encoding="utf-8")
    return out
