# Configure CORS, cookies and security headers

**Fix**
- CORS: list exact origins. Never combine credentials with `*` or a reflected origin.
- Cookies: `Secure`, `HttpOnly`, `SameSite=Lax` (or `Strict`).
- Headers:
  - `Content-Security-Policy`
  - `X-Content-Type-Options: nosniff`
  - `frame-ancestors` or `X-Frame-Options`
  - `Referrer-Policy`
  - `Strict-Transport-Security` (HTTPS only)
- Hide framework banners (`X-Powered-By`).

```js
app.use(helmet());
app.use(cors({ origin: ["https://app.example.com"], credentials: true }));
```
```python
app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)
```

**References:** CWE-942, CWE-614, CWE-693, OWASP Secure Headers Project.
