# Keep hooks local, reviewed and offline

**Why it matters.** Hooks, status lines and credential helpers run automatically with your user's privileges. A hook that downloads and runs a script hands your machine to whoever controls that URL. A hook that sends data out can leak your repository.

**Secure pattern**
- Commit the hook script into the repo, review it, and run the local copy with an absolute or project-relative path (`$CLAUDE_PROJECT_DIR`).
- No network access in hooks unless essential, and never send repo content or secrets.
- Review hook changes like code (CODEOWNERS on `.claude/`).

```json
{
  "hooks": {
    "PostToolUse": [{ "matcher": "Edit|Write",
      "hooks": [{ "type": "command", "command": "\"$CLAUDE_PROJECT_DIR\"/.claude/hooks/format.sh" }] }]
  }
}
```

**References:** CWE-829, CWE-494.
