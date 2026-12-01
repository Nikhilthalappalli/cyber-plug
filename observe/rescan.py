"""Incremental threat check of the files changed in one turn.

Started in the background by the Stop hook (observe.capture.start_rescan) with an interpreter
that has the scanner's dependencies, so the turn never waits for it. It scans only the given
files offline, merges the result into the threat history (only those files can be marked
fixed), appends a `scan` event to the session timeline and re-renders the dashboard.

Unlike the rest of `observe`, this module imports the scanner and so needs pyyaml.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from . import analyzer as A
from . import capture as C
from . import state as S

MAX_FILES = 200


def rescan(root: str | Path, files: list[str], session: str | None = None) -> dict:
    """Scan `files` (project-relative), merge into the threat history and return the changes."""
    from scanner.engine import scan  # needs the plugin's dependencies

    root = Path(root).resolve()
    rel = sorted({S.clean_path(f, str(root)) for f in files if f})[:MAX_FILES]
    rel = [f for f in rel if C.is_inside_project(f)]
    if not rel:
        return {"opened": [], "reopened": [], "fixed": [], "files": []}
    result = scan(root, network=False, only=rel)
    findings = [f.to_dict() for f in result.findings]
    sid = S.clean(session, 128) or None
    def fn(st: dict) -> dict:
        ch = S.sync_threats(st, findings, scope_files=rel, session=sid)
        if C.analysis_enabled():
            A.threat_insights(st, ch["opened"] + ch["reopened"], sid)
        return ch

    changes = S.update(root, fn)
    ev = {"ts": S.now(), "event": "scan", "session": sid or "", "files": rel[:20],
          "opened": len(changes["opened"]) + len(changes["reopened"]), "fixed": len(changes["fixed"]),
          "detail_untrusted": _describe(changes, len(rel))}
    if sid:
        C.append_event(root, ev)
    if C.dashboard_enabled():
        from dashboard.observe_report import write as write_dashboard

        write_dashboard(root)
    return {**changes, "files": rel}


def _describe(changes: dict, n_files: int) -> str:
    opened = len(changes["opened"]) + len(changes["reopened"])
    fixed = len(changes["fixed"])
    checked = f"checked {n_files} changed file{'s' if n_files != 1 else ''}"
    if not opened and not fixed:
        return f"No new threats; {checked}"
    parts = []
    if opened:
        parts.append(f"{opened} new threat{'s' if opened != 1 else ''}")
    if fixed:
        parts.append(f"{fixed} fixed")
    return f"{', '.join(parts)}; {checked}"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="observe-rescan")
    p.add_argument("root")
    p.add_argument("--session", default=None)
    p.add_argument("files", nargs="*")
    args = p.parse_args(argv)
    rescan(args.root, args.files, args.session)
    return 0
