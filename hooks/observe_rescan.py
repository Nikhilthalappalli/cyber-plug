"""Background worker: incremental threat check after a turn. Started by observe_hook.py at Stop.

Runs detached with the plugin venv's interpreter, so failures here never touch the session.
Errors go to .cyberplug/observe/rescan.log (last run only).
"""

from __future__ import annotations

import sys
import traceback
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.append(str(PLUGIN_ROOT))


def main() -> int:
    try:
        from observe.rescan import main as run

        return run(sys.argv[1:])
    except Exception:  # noqa: BLE001
        try:
            root = Path(sys.argv[1]).resolve()
            log = root / ".cyberplug" / "observe" / "rescan.log"
            log.write_text(traceback.format_exc(), encoding="utf-8")
        except Exception:  # noqa: BLE001
            pass
        return 1


if __name__ == "__main__":
    sys.exit(main())
