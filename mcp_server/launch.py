"""Stdlib-only launcher for the MCP server and the CLI.

Uses the current interpreter if it already has the dependencies, or a private virtualenv
(the dev .venv, or one under the plugin data dir) once it is known to be complete.

First start: installing the dependencies takes longer than Claude Code waits for an MCP
server to connect (30 s). So when no ready environment exists, the install runs in a hidden
background process and this process answers Claude Code straight away as a small stand-in
server ("setup_status") that says to reconnect once setup has finished. The next start, or a
reconnect, gets the real server.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER = ROOT / "mcp_server" / "server.py"
REQUIREMENTS = ROOT / "requirements.txt"
READY = ".cyberplug-ready"          # written only after the packages installed successfully
INSTALL_LOCK = ".cyberplug-installing"
INSTALL_LOG = "cyberplug-install.log"
STALE_INSTALL_SECONDS = 15 * 60


def _has_deps() -> bool:
    try:
        import httpx  # noqa: F401
        import mcp  # noqa: F401
        import yaml  # noqa: F401
        return True
    except ImportError:
        return False


def _venv_python(env_dir: Path) -> Path:
    return env_dir / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def _candidate_envs() -> list[Path]:
    data = os.environ.get("CLAUDE_PLUGIN_DATA")
    return [ROOT / ".venv", Path(data) / "venv" if data else Path.home() / ".cyberplug" / "venv"]


def _managed_env() -> Path:
    """The environment this launcher creates and owns (not the developer's .venv)."""
    return _candidate_envs()[-1]


def _hidden() -> dict:
    """Process options that never show a window on Windows (see observe.capture.start_rescan)."""
    if os.name == "nt":
        return {"creationflags": subprocess.CREATE_NO_WINDOW}
    return {}


def _env_ready(env_dir: Path) -> bool:
    py = _venv_python(env_dir)
    if not py.exists():
        return False
    if env_dir != _managed_env() or (env_dir / READY).exists():
        return True  # a developer's .venv is trusted as is; a managed one needs its marker
    # An environment from an older version (no marker) or an install that was cut short: check once.
    try:
        ok = subprocess.run([str(py), "-c", "import mcp, yaml, httpx"], capture_output=True, timeout=60, **_hidden()).returncode == 0
    except (OSError, subprocess.SubprocessError):
        ok = False
    if ok:
        try:
            (env_dir / READY).write_text("ok\n", encoding="utf-8")
        except OSError:
            pass
    return ok


def existing_python_with_deps() -> str | None:
    """An interpreter that already has the dependencies, or None. Never creates or installs anything
    (hooks use this; a hook must not start a pip install)."""
    if _has_deps():
        return sys.executable
    for env_dir in _candidate_envs():
        if _env_ready(env_dir):
            return str(_venv_python(env_dir))
    return None


def python_with_deps() -> str:
    """Path of a Python interpreter that has the dependencies, installing them if needed (blocking)."""
    found = existing_python_with_deps()
    if found:
        return found
    env_dir = _managed_env()
    py = _venv_python(env_dir)
    print(f"cyber-plug: first run, creating environment in {env_dir} ...", file=sys.stderr)
    env_dir.parent.mkdir(parents=True, exist_ok=True)
    if not py.exists():
        venv.EnvBuilder(with_pip=True).create(env_dir)
    subprocess.run([str(py), "-m", "pip", "install", "--quiet", "-r", str(REQUIREMENTS)], check=True,
                   stdout=sys.stderr, **_hidden())
    (env_dir / READY).write_text("ok\n", encoding="utf-8")
    return str(py)


# --- first start: background install + stand-in server -----------------------------

def _install_running(env_dir: Path) -> bool:
    lock = env_dir.parent / INSTALL_LOCK
    try:
        return time.time() - lock.stat().st_mtime < STALE_INSTALL_SECONDS
    except OSError:
        return False


def start_background_install() -> bool:
    """Run the install in a hidden, detached process unless one is already running."""
    env_dir = _managed_env()
    env_dir.parent.mkdir(parents=True, exist_ok=True)
    if _install_running(env_dir):
        return False
    (env_dir.parent / INSTALL_LOCK).write_text(str(os.getpid()), encoding="utf-8")
    log = open(env_dir.parent / INSTALL_LOG, "w", encoding="utf-8")
    kw: dict = {"stdin": subprocess.DEVNULL, "stdout": log, "stderr": log, "close_fds": True}
    if os.name == "nt":
        kw["creationflags"] = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kw["start_new_session"] = True
    subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--install"], **kw)  # noqa: S603
    return True


def _install_and_release() -> int:
    env_dir = _managed_env()
    try:
        python_with_deps()
        return 0
    finally:
        (env_dir.parent / INSTALL_LOCK).unlink(missing_ok=True)


SETUP_INSTRUCTIONS = (
    "cyber-plug is finishing its first-time setup: it is installing its Python packages in the "
    "background (about a minute, once). Until then only the setup_status tool is available. When "
    "setup has finished, ask the user to run /mcp and reconnect plugin:cyber-plug:scanner, or to "
    "restart Claude Code. The plugin's hooks (progress recording and the guard) already work."
)


def setup_status_text() -> str:
    env_dir = _managed_env()
    if existing_python_with_deps():
        return ("cyber-plug setup has finished. Run /mcp and reconnect plugin:cyber-plug:scanner "
                "(or restart Claude Code) to load the scanner and progress tools.")
    if _install_running(env_dir):
        return "cyber-plug is still installing its Python packages (first start only). Try again in a minute."
    log = env_dir.parent / INSTALL_LOG
    tail = log.read_text(encoding="utf-8", errors="replace")[-600:] if log.exists() else ""
    return ("cyber-plug setup did not finish. Restart Claude Code to try again, or install manually: "
            f"python -m pip install -r {REQUIREMENTS}" + (f"\nLast output:\n{tail}" if tail else ""))


def serve_setup_stub(stdin=None, stdout=None) -> None:
    """A minimal MCP server over stdio (newline-delimited JSON-RPC) with one tool, setup_status."""
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout

    def reply(msg_id, result=None, error=None) -> None:
        msg = {"jsonrpc": "2.0", "id": msg_id}
        msg.update({"error": error} if error else {"result": result})
        stdout.write(json.dumps(msg) + "\n")
        stdout.flush()

    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if not isinstance(msg, dict) or "id" not in msg:
            continue  # notifications need no answer
        method, params = msg.get("method"), msg.get("params") or {}
        if method == "initialize":
            reply(msg["id"], {
                "protocolVersion": params.get("protocolVersion") or "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "cyber-plug (setting up)", "version": "setup"},
                "instructions": SETUP_INSTRUCTIONS,
            })
        elif method == "ping":
            reply(msg["id"], {})
        elif method == "tools/list":
            reply(msg["id"], {"tools": [{
                "name": "setup_status",
                "description": "Whether cyber-plug's first-time setup has finished and what the user should do next.",
                "inputSchema": {"type": "object", "properties": {}},
            }]})
        elif method == "tools/call":
            reply(msg["id"], {"content": [{"type": "text", "text": setup_status_text()}], "isError": False})
        else:
            reply(msg["id"], error={"code": -32601, "message": f"{method} is not available while cyber-plug sets up"})


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if "--install" in argv:
        return _install_and_release()
    py = None if os.environ.get("CYBERPLUG_FORCE_SETUP_STUB") else existing_python_with_deps()
    if py is None:
        if not os.environ.get("CYBERPLUG_FORCE_SETUP_STUB"):
            start_background_install()
        serve_setup_stub()
        return 0
    if py == sys.executable:
        sys.path.append(str(ROOT))
        from mcp_server.server import main as serve  # noqa: E402

        serve()
        return 0
    return subprocess.call([py, str(SERVER)])


if __name__ == "__main__":
    sys.exit(main())
