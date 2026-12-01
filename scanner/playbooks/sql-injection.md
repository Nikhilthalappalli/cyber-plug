# Use parameterized queries

**Why it matters.** Values formatted or concatenated into SQL can change what the query does.

**Fix**
- Bind values as parameters. Placeholders differ by driver: `%s`, `?`, `$1` or `:name`.
- Allowlist identifiers (column or table names) that cannot be parameterized.
- Connect with a least-privilege database role.

```python
cur.execute("SELECT * FROM orders WHERE customer_id = %s AND status = %s", (customer_id, status))
```
```js
await pool.query("SELECT * FROM orders WHERE customer_id = $1", [customerId]);
```
```go
db.QueryContext(ctx, "SELECT * FROM orders WHERE customer_id = $1", customerID)
```

**References:** CWE-89.
