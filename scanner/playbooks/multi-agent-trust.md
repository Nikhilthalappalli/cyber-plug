# Treat other agents' output as data

**Why it matters.** If a sub-agent read untrusted content, its output may carry that content's intent. Feeding that output into another agent's instruction channel passes the manipulation along the chain.

**Secure pattern**
- Exchange structured, schema-validated results between agents, not free text.
- Put peer-agent output in user/tool messages with delimiters, never in the system prompt.
- Give each agent its own least-privilege tool set; the agent that reads untrusted data should not hold powerful tools.

```python
findings = ResearchResult.model_validate_json(researcher_output)
messages = [{"role": "user", "content": f"<research_result>{findings.model_dump_json()}</research_result>"}]
```

**References:** OWASP LLM01:2025, LLM06:2025.
