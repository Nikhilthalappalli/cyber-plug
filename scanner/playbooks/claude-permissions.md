# Scope Claude Code permissions to the task

**Why it matters.** Allow rules skip the approval prompt. Broad rules turn any instruction the agent picks up, from a README, an issue or a web page, into an action that runs without you seeing it:
- `Bash`, `Bash(python:*)` or `Bash(curl:*)`
- unrestricted `WebFetch`
- `bypassPermissions`

**Secure pattern**
- Allow exact commands, not interpreters or downloaders.
- Restrict WebFetch to the domains you need.
- Deny reads of secrets and writes to the agent's own settings.
- Use `bypassPermissions` only inside disposable sandboxes.

`.claude/settings.json`
```json
{
  "permissions": {
    "allow": ["Bash(npm test)", "Bash(npm run lint)", "Bash(git status)", "Bash(git diff:*)",
              "WebFetch(domain:docs.python.org)"],
    "deny": ["Read(./.env)", "Read(./.env.*)", "Read(./secrets/**)",
             "Edit(./.claude/settings*.json)", "Bash(curl:*)", "Bash(wget:*)"]
  }
}
```

**References:** OWASP LLM06:2025; Claude Code docs: settings and permissions.
