# Send baseline security headers

Found by the opt-in local dynamic probe.

| Header | Recommended value |
| --- | --- |
| Content-Security-Policy | `default-src 'self'; img-src 'self'; frame-ancestors 'none'` (tune per app) |
| X-Content-Type-Options | `nosniff` |
| Referrer-Policy | `strict-origin-when-cross-origin` |
| Strict-Transport-Security | `max-age=31536000; includeSubDomains` (HTTPS only) |
| X-Powered-By / Server | remove or genericize |

Express: `helmet()`. Django: `SecurityMiddleware` + `django-csp`. FastAPI/Starlette: add a small middleware that sets these headers.

**References:** CWE-693, OWASP Secure Headers Project.
