# Treat model output as untrusted input

**Why it matters.** Model output can be steered by any content in the model's context. Passing it straight to `eval`, a shell, SQL, a URL or a file path gives that content the same power.

**Secure pattern**
- Ask for structured output (JSON / tool calls) and validate it against a strict schema.
- Map the output to an allowlist of predefined actions instead of executing it.
- Use parameterized SQL under a read-only role, allowlisted hosts for HTTP, and paths confined to a base directory.
- If code execution is the product, run it in a disposable sandbox (container/VM, no secrets, no network).

**Before**
```python
cmd = llm.invoke(f"Write a shell command to {task}").content
subprocess.run(cmd, shell=True)
```

**After**
```python
ACTIONS = {"list_reports": list_reports, "disk_usage": disk_usage}
choice = Choice.model_validate_json(llm.invoke(prompt).content)  # pydantic: {"action": Literal[...]}
result = ACTIONS[choice.action]()
```

**References:** OWASP LLM05:2025 Improper Output Handling, LLM06:2025 Excessive Agency.
