# Replace general-purpose execution tools with narrow ones

**Why it matters.** A shell, Python REPL or unsandboxed code executor turns any successful manipulation of the model into code execution with your credentials.

**Secure pattern**
- Build purpose-specific tools (`get_invoice(id)`, `run_tests()`), not "run anything".
- Validate every argument and hard-code the program being run; never use `shell=True`.
- When execution is essential, run it in a Docker or VM sandbox:
  - non-root user
  - no mounted secrets
  - outbound network blocked
  - CPU and time limits
- Keep framework safety switches (`allow_dangerous_code`, etc.) off.

**Before**
```python
@tool
def run(command: str) -> str:
    """Run a shell command."""
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout
```

**After**
```python
@tool
def run_tests(path: str = "tests") -> str:
    """Run the project's test suite for a sub-directory of tests/."""
    target = (REPO / path).resolve()
    if not target.is_relative_to(REPO / "tests"):
        raise ValueError("path must be inside tests/")
    return subprocess.run(["pytest", "-q", str(target)], capture_output=True, text=True, timeout=300).stdout
```

**References:** OWASP LLM06:2025 Excessive Agency.
