# Render model output safely

**Why it matters.** Model output may contain HTML or markdown planted through the prompt. Rendered raw, it can:
- run scripts in the page (XSS)
- make the browser load remote images or links whose URLs carry conversation data

**Secure pattern**
- Render as plain text, or markdown with raw HTML disabled.
- Sanitize any HTML with DOMPurify (JS) or nh3/bleach (Python).
- Block or proxy remote images in model output; show link destinations before navigating.
- Set a strict Content-Security-Policy (for example `img-src 'self'`).

```tsx
<ReactMarkdown skipHtml urlTransform={(url) => (isAllowedHost(url) ? url : "")}>{answer}</ReactMarkdown>
```

**References:** OWASP LLM05:2025 Improper Output Handling, CWE-79.
