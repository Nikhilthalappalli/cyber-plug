# Validate tool arguments like public API input

**Why it matters.** The model writes tool arguments, and its context may contain attacker text. Expect paths outside the workspace, internal URLs and extra SQL clauses.

**Secure pattern**
- Declare a strict input schema (types, enums, max lengths, patterns).
- Paths: resolve, then require `is_relative_to(base)`.
- URLs: parse, allowlist hostnames, reject private/loopback IPs after DNS resolution, disable redirects.
- SQL: the model supplies values only; bind them as parameters.

**Example (Python MCP tool)**
```python
BASE = Path("/srv/workspace").resolve()

@mcp.tool()
def read_file(relative_path: str) -> str:
    """Read a text file from the workspace."""
    p = (BASE / relative_path).resolve()
    if not p.is_relative_to(BASE):
        raise ValueError("path escapes the workspace")
    return p.read_text()[:100_000]
```

**References:** OWASP LLM06:2025, CWE-20.
