# Upgrade vulnerable dependencies

**Fix**
1. Upgrade to the fixed version named in the finding (or the latest patch release in your major line).
2. Regenerate and commit the lockfile.
3. For transitive dependencies, upgrade the direct parent, or use an override (npm `overrides`, pnpm `pnpm.overrides`, `uv`/pip constraints).
4. Re-run the scan; automate with Dependabot or Renovate.

```bash
npm install express@^4.21.2 && npm audit
uv lock --upgrade-package jinja2
```

**References:** CWE-1395, OWASP LLM03:2025 Supply Chain (for AI dependencies).
