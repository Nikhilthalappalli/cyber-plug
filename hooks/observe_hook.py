"""cyber-plug observe hook: records what the agent does into .cyberplug/observe/.

Registered for SessionStart, UserPromptSubmit, PostToolUse, PostToolUseFailure, SubagentStart,
SubagentStop, PreCompact, Stop and SessionEnd. Reads the payload on stdin.

Prints to stdout only on SessionStart, and only the hookSpecificOutput JSON carrying the fenced
ledger summary (stdout there becomes model context; CYBERPLUG_OBSERVE_CONTEXT=off suppresses it).
Never blocks, always exits 0. Stdlib only. Disable recording with CYBERPLUG_OBSERVE=off.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.append(str(PLUGIN_ROOT))


def main() -> int:
    try:
        from observe.capture import handle, project_root, session_start_output  # inside try: fail open

        payload = json.loads(sys.stdin.buffer.read().decode("utf-8", "replace") or "{}")
        ev = handle(payload)
        out = session_start_output(project_root(payload)) if ev and ev["event"] == "session_start" else None
        if out:
            sys.stdout.write(json.dumps(out))
    except Exception as exc:  # noqa: BLE001 - observability must never break the session
        print(f"cyber-plug observe: skipped ({type(exc).__name__}: {exc})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
