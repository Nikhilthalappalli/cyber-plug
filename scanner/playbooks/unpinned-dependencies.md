# Pin versions and commit a lockfile

**Why it matters.** `*`, `latest` or unpinned requirements install whatever is newest at install time, including a compromised release.

**Fix**
- Declare version ranges (`^4.21.0`, `>=2.31,<3`) and commit the lockfile (`package-lock.json`, `uv.lock`, `poetry.lock`).
- Install with the lockfile in CI (`npm ci`, `uv sync --frozen`).
- Optionally require hashes (`pip install --require-hashes`).

**References:** CWE-1104.
