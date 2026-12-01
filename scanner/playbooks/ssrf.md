# Restrict where the server sends requests

**Why it matters.** If users, or a model, choose the URL, the server can be pointed at internal services or cloud metadata endpoints.

**Fix**
- Allowlist hostnames or URL prefixes.
- Resolve DNS and reject private, loopback and link-local addresses.
- Disable redirects (or re-validate each hop); set short timeouts.
- Route outbound fetches through an egress proxy with an allowlist.

```python
ALLOWED = {"api.github.com", "hooks.slack.com"}
host = urlparse(url).hostname
if host not in ALLOWED:
    raise ValueError("destination not allowed")
httpx.get(url, follow_redirects=False, timeout=5)
```

**References:** CWE-918.
