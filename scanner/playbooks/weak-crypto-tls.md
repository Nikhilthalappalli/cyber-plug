# Use current algorithms and keep TLS verification on

**Fix**
- Integrity: SHA-256 or better. Passwords: argon2id, bcrypt or scrypt. Never MD5 or SHA-1 for security.
- For non-security hashing in Python, mark it explicitly: `hashlib.md5(data, usedforsecurity=False)`.
- TLS: never disable certificate checks (`verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify`). For private CAs, add the CA bundle instead.
- JWT: verify with an explicit algorithms allowlist; never accept `none`.

```python
httpx.get(url, verify="/etc/ssl/certs/internal-ca.pem")
```
```js
jwt.verify(token, publicKey, { algorithms: ["RS256"] });
```

**References:** CWE-327, CWE-328, CWE-295, CWE-347.
