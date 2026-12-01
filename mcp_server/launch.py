"""Stdlib-only launcher for the MCP server and the CLI.

Uses the current interpreter if it already has the dependencies; otherwise creates
(once) a private virtualenv under the plugin data dir and runs there.
"""

from __future__ import annotations

import os
import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER = ROOT / "mcp_server" / "server.py"
REQUIREMENTS = ROOT / "requirements.txt"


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


def existing_python_with_deps() -> str | None:
    """An interpreter that already has the dependencies, or None. Never creates or installs anything
    (hooks use this; a hook must not start a pip install)."""
    if _has_deps():
        return sys.executable
    for env_dir in _candidate_envs():
        if _venv_python(env_dir).exists():
            return str(_venv_python(env_dir))
    return None


def python_with_deps() -> str:
    """Path of a Python interpreter that has the plugin's dependencies installed."""
    if _has_deps():
        return sys.executable
    for env_dir in _candidate_envs():
        if _venv_python(env_dir).exists():
            return str(_venv_python(env_dir))
    env_dir = _candidate_envs()[-1]
    py = _venv_python(env_dir)
    print(f"cyber-plug: first run, creating environment in {env_dir} ...", file=sys.stderr)
    env_dir.parent.mkdir(parents=True, exist_ok=True)
    venv.EnvBuilder(with_pip=True).create(env_dir)
    subprocess.run([str(py), "-m", "pip", "install", "--quiet", "-r", str(REQUIREMENTS)], check=True, stdout=sys.stderr)
    return str(py)


def main() -> int:
    py = python_with_deps()
    if py == sys.executable:
        sys.path.append(str(ROOT))
        from mcp_server.server import main as serve  # noqa: E402

        serve()
        return 0
    return subprocess.call([py, str(SERVER)])


if __name__ == "__main__":
    sys.exit(main())
