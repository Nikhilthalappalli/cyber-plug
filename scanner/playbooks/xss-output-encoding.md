# Encode output; sanitize any HTML you must render

**Why it matters.** Strings inserted into a page as HTML run as script if they contain markup.

**Fix**
- Use text APIs: `textContent`, JSX text, and auto-escaping templates (Jinja2 autoescape, Django templates).
- If HTML is required, sanitize it with DOMPurify (JS) or nh3/bleach (Python).
- Return JSON from APIs instead of echoing request values into HTML.
- Add a Content-Security-Policy as defense in depth.

```js
el.textContent = comment.body;                       // not innerHTML
el.innerHTML = DOMPurify.sanitize(trustedMarkdownHtml);
```

**References:** CWE-79.
