# Require approval for irreversible or external actions

**Why it matters.** Deleting data, sending messages, moving money or deploying should not happen just because the model decided to. This matters most when its context includes emails, web pages or documents written by others.

**Secure pattern**
- Mark destructive tools and require explicit confirmation showing the exact action.
- Add hard limits in code (amount caps, recipient allowlists, rate limits).
- Log every approved action with who approved it.

**LangGraph**
```python
graph = builder.compile(checkpointer=memory, interrupt_before=["delete_records"])
```

**MCP (Python SDK): annotate the tool so clients prompt the user**
```python
@mcp.tool(annotations=ToolAnnotations(destructiveHint=True))
def delete_record(record_id: str) -> str: ...
```

**Vercel AI SDK:** set `needsApproval: true` on the tool, or keep the action out of automatic tool execution and confirm it in the UI.

**References:** OWASP LLM06:2025 Excessive Agency.
