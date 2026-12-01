"""Command line: `python -m scanner.cli scan [path] [options]`."""

from __future__ import annotations

import argparse
import json
import os
import sys
import webbrowser
from pathlib import Path

from .engine import STATE_DIR, scan
from .findings import CATEGORIES, Severity


def _summary(result: dict) -> str:
    s = result["score"]
    lines = [
        f"cyber-plug {result['version']}: {result['root']}",
        f"Score {s['score']}/100 (grade {s['grade']}), overall threat: {s['level']}",
        "Findings: " + ", ".join(f"{s['counts'][k]} {k}" for k in ("critical", "high", "medium", "low", "info")),
        "",
    ]
    for c in s["categories"]:
        total = sum(c["counts"].values())
        if total:
            lines.append(f"  {c['label']:<30} {c['level']:<9} {total} finding(s)")
    top = [f for f in result["findings"] if f["severity"] in ("critical", "high")][:15]
    if top:
        lines += ["", "Top findings:"]
        for f in top:
            loc = f"{f['file']}:{f['line']}" if f["line"] else (f["file"] or "(project)")
            lines.append(f"  [{f['severity'].upper():8}] {f['title']}  ({loc}, {f['rule_id']})")
    return "\n".join(lines)


def _abs(path: str) -> Path:
    p = Path(path)
    return p if p.is_absolute() else Path(os.environ.get("CYBERPLUG_CWD") or os.getcwd()) / p


def _observe(args) -> int:
    from dashboard.observe_report import write as write_observe
    from observe import ledger, state

    root = _abs(args.path).resolve()
    if not root.is_dir():
        print(f"not a directory: {root}", file=sys.stderr)
        return 2
    if args.action == "serve":
        from observe.live import LiveServer

        srv = LiveServer(root, args.port)
        print(f"Live dashboard for {root}\n{srv.url}\nOnly this computer can open it, and only with this link. "
              "Press Ctrl+C to stop.", flush=True)
        if args.open:
            webbrowser.open(srv.url)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.stopping.set()
            srv.httpd.server_close()
        return 0
    out = write_observe(root, _abs(args.out) if args.out else None)
    c = ledger.counts(state.load(root))
    for kind in ("features", "bugs", "threats"):
        parts = ", ".join(f"{n} {status.replace('_', ' ')}" for status, n in sorted(c[kind].items())) or "none"
        print(f"{kind.capitalize()}: {parts}")
    print(f"\nDashboard: {out.resolve()}", file=sys.stderr)
    if args.open:
        webbrowser.open(out.resolve().as_uri())
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="cyberplug", description="AI-aware vulnerability scanner")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a project")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--category", action="append", choices=list(CATEGORIES), help="limit to category (repeatable)")
    s.add_argument("--offline", action="store_true", help="no network: skip CVE and registry lookups")
    s.add_argument("--exclude", action="append", default=[], help="glob of paths to skip (repeatable)")
    s.add_argument("--json", action="store_true", help="print the full JSON result")
    s.add_argument("--dashboard", metavar="FILE", nargs="?", const="", help="write the HTML dashboard (default .cyberplug/dashboard.html)")
    s.add_argument("--open", action="store_true", help="open the dashboard in a browser")
    s.add_argument("--fail-on", choices=[x.value for x in Severity if x != Severity.INFO],
                   help="exit 1 if any finding is at or above this severity")
    s.add_argument("--no-cache", action="store_true", help="do not write .cyberplug/ state")
    o = sub.add_parser("observe", help="agent progress: render the observe dashboard")
    o.add_argument("action", choices=["report", "serve"],
                   help="report: write the progress dashboard; serve: live dashboard on 127.0.0.1 until Ctrl+C")
    o.add_argument("path", nargs="?", default=".")
    o.add_argument("--out", metavar="FILE", help="report: output file (default .cyberplug/observe/dashboard.html)")
    o.add_argument("--port", type=int, default=0, help="serve: port on 127.0.0.1 (default: any free port)")
    o.add_argument("--open", action="store_true", help="open the dashboard in a browser")
    args = p.parse_args(argv)

    if args.cmd == "observe":
        return _observe(args)

    target = Path(args.path)
    if not target.is_absolute():  # relative to the caller's directory when launched via cyberplug.py
        target = Path(os.environ.get("CYBERPLUG_CWD") or os.getcwd()) / target
    result = scan(target, categories=args.category, network=not args.offline,
                  exclude=args.exclude, persist=not args.no_cache).to_dict()

    print(json.dumps(result, indent=2) if args.json else _summary(result))

    if args.dashboard is not None or args.open:
        from dashboard.generator import write
        out = Path(args.dashboard) if args.dashboard else Path(result["root"]) / STATE_DIR / "dashboard.html"
        if not out.is_absolute():
            out = Path(os.environ.get("CYBERPLUG_CWD") or os.getcwd()) / out
        write(result, out)
        print(f"\nDashboard: {out.resolve()}", file=sys.stderr)
        if args.open:
            webbrowser.open(out.resolve().as_uri())

    if args.fail_on:
        threshold = Severity(args.fail_on).rank
        if any(Severity(f["severity"]).rank >= threshold for f in result["findings"]):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
