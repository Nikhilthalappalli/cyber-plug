# Pin and review the MCP servers you connect

**Why it matters.** MCP servers run with your privileges, or receive your tool calls. Their tool descriptions go straight into the agent's context. Several common setups let new code run without review:
- unpinned `npx -y package` downloads, which fetch the newest release on every start
- auto-trusting every project server
- inline tokens in `.mcp.json`

**Secure pattern**
- Pin exact versions (`package@1.4.2`); review the changelog and tool list before upgrading.
- Approve project servers individually; do not set `enableAllProjectMcpServers`.
- Reference credentials via environment variables (`"API_KEY": "${API_KEY}"`).
- Remote servers: HTTPS only, from vendors you trust, OAuth over static tokens.

```json
{
  "mcpServers": {
    "files": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "./docs"] },
    "issues": { "type": "http", "url": "https://mcp.example.com/mcp", "headers": { "Authorization": "Bearer ${ISSUES_TOKEN}" } }
  }
}
```

**References:** OWASP LLM03:2025 Supply Chain, LLM06:2025.
