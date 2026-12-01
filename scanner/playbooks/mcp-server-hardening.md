# Harden MCP servers you build

**Why it matters.** An MCP server's tools can be called by anything that can reach it.

**Secure pattern**
- Local servers: use the stdio transport, or bind HTTP to `127.0.0.1` only.
- Remote servers:
  - require authentication (OAuth 2.1)
  - validate `Origin`/`Host` headers to stop DNS rebinding
  - serve over TLS
- Least privilege: each tool gets only the credentials and scopes it needs.
- Validate tool inputs (see the tool-validation playbook) and log calls.

```python
mcp.run(transport="streamable-http", host="127.0.0.1", port=8765)
```

**References:** OWASP LLM06:2025; MCP specification security best practices.
