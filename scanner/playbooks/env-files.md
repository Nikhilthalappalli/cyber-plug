# Keep environment files out of git and out of agent context

**Fix**
1. Commit only a `.env.example` with placeholder values.
2. Add `.env` and `.env.*` (but not `.env.example`) to `.gitignore`.
3. If a real `.env` was committed: rotate every value in it, then purge it from history (git filter-repo).
4. Stop agents from reading it: add `"deny": ["Read(./.env)", "Read(./.env.*)"]` to `.claude/settings.json`. The cyber-plug guard hook also asks before such reads.

```gitignore
.env
.env.*
!.env.example
```

**References:** CWE-538, CWE-798.
