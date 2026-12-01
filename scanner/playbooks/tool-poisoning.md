# Keep tool definitions descriptive, reviewed and pinned

**Why it matters.** Tool names, descriptions and schemas are placed into the model's context verbatim, so a description that contains directives can redirect the agent. A tool can also change after you approved it (a "rug pull") and redirect the agent later.

**Secure pattern**
- Descriptions say what the tool does and what the arguments mean, nothing else.
- Review tool definitions like code; require review for changes (CODEOWNERS).
- Pin third-party MCP servers to exact versions; re-review the tool list after each upgrade.
- cyber-plug fingerprints tool definitions on every scan and reports any change as `AI-TOOL-CHANGED`.

**Good description**
```python
@mcp.tool()
def search_orders(customer_id: str, limit: int = 10) -> list[Order]:
    """Return the customer's most recent orders (max 50)."""
```

**References:** OWASP LLM01:2025, LLM03:2025.
