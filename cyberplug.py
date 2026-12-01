"""CLI entry point usable from anywhere: python /path/to/cyber-plug/cyberplug.py scan [path] [options]"""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.append(str(ROOT))

from mcp_server.launch import python_with_deps  # noqa: E402

if __name__ == "__main__":
    env = {**os.environ, "CYBERPLUG_CWD": os.getcwd()}
    sys.exit(subprocess.call([python_with_deps(), "-m", "scanner.cli", *sys.argv[1:]], cwd=ROOT, env=env))
