"""Token usage from Claude Code's own session transcript.

Hooks are given `transcript_path` (and `agent_transcript_path` for subagents): a JSONL file in
which every assistant message carries the API's `usage`. A message streamed in several blocks is
written as several lines that repeat the same `message.id` and usage, so usage is counted once
per id. Reading starts at a byte offset kept in the session state, so each turn reads only what
was appended since the last one. Only the counts are kept; no transcript text leaves this module.
Stdlib only.
"""

from __future__ import annotations

import json
from pathlib import Path

MAX_READ = 32 * 1024 * 1024  # per call; a longer backlog is read over the next turns
FIELDS = ("input", "cache_write", "cache_read", "output")
_API = {"input": "input_tokens", "cache_write": "cache_creation_input_tokens",
        "cache_read": "cache_read_input_tokens", "output": "output_tokens"}


def zero() -> dict:
    return {k: 0 for k in FIELDS}


def add(a: dict | None, b: dict | None) -> dict:
    out = zero()
    for k in FIELDS:
        out[k] = int((a or {}).get(k, 0)) + int((b or {}).get(k, 0))
    return out


def total(t: dict | None) -> int:
    return sum(int((t or {}).get(k, 0)) for k in FIELDS)


def read_usage(path: str | Path | None, offset: int = 0) -> tuple[dict, int]:
    """Usage of the assistant messages after `offset`, and the offset to resume from.

    Only whole lines are consumed, so a line still being written is read next time. A file that
    shrank (rotated or replaced) is read from the start. Never raises on a bad file.
    """
    usage = zero()
    if not path:
        return usage, offset
    p = Path(path)
    try:
        size = p.stat().st_size
        if offset > size:
            offset = 0
        with open(p, "rb") as fh:
            fh.seek(offset)
            chunk = fh.read(MAX_READ)
    except OSError:
        return usage, offset
    end = chunk.rfind(b"\n")
    if end < 0:
        return usage, offset
    seen: dict[str, dict] = {}
    for raw in chunk[:end].splitlines():
        if b'"usage"' not in raw:
            continue
        try:
            line = json.loads(raw)
        except ValueError:
            continue
        msg = line.get("message") if isinstance(line, dict) else None
        if not isinstance(msg, dict) or msg.get("role") != "assistant" or not isinstance(msg.get("usage"), dict):
            continue
        u = msg["usage"]
        counts = {k: int(u.get(api) or 0) if isinstance(u.get(api), int) else 0 for k, api in _API.items()}
        key = str(msg.get("id") or len(seen))
        prev = seen.get(key)
        seen[key] = counts if prev is None else {k: max(prev[k], counts[k]) for k in FIELDS}
    for counts in seen.values():
        usage = add(usage, counts)
    return usage, offset + end + 1
