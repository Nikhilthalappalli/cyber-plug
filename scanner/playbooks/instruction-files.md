# Protect agent instruction files

**Why it matters.** Agents load several kinds of file into context automatically, and anyone who can edit them can steer every session that loads them:
- `CLAUDE.md` and `AGENTS.md`
- rules files (`.cursor/rules`, `.github/copilot-instructions.md`)
- custom commands, agents and skills

**Secure pattern**
- Require review for changes: add a CODEOWNERS entry for `CLAUDE.md`, `AGENTS.md` and the `.claude/`, `.cursor/` and `.github/` instruction paths.
- Keep the files plain text. No encoded blobs, no invisible characters, no instructions to skip approvals or hide actions.
- Check contributed instruction files from forks before running an agent on that branch.
- Run `/cyber-plug:scan-ai` after pulling changes to these files.

```text
# .github/CODEOWNERS
/CLAUDE.md          @your-org/maintainers
/AGENTS.md          @your-org/maintainers
/.claude/           @your-org/maintainers
```

**References:** OWASP LLM01:2025 Prompt Injection.
