# Cap agent loops, tokens and spend

**Why it matters.** Loops without limits can run indefinitely, repeat side effects and run up large bills ("denial of wallet").

**Secure pattern**
- Step/iteration caps on every agent loop.
- `max_tokens` on every model call; timeouts on every tool.
- Per-user rate limits and a daily budget alert.

```python
agent = AgentExecutor(agent=a, tools=tools, max_iterations=15, max_execution_time=120)

for step in range(MAX_STEPS):  # hand-written loops
    ...
else:
    raise RuntimeError("step budget exhausted")
```

**References:** OWASP LLM10:2025 Unbounded Consumption.
