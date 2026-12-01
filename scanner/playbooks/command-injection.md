# Run programs without a shell; never evaluate data

**Why it matters.** When a shell parses a string built from data, special characters in that data become extra commands. `eval` and `exec` run data as code.

**Fix**
- Pass an argument list and no shell (Python `subprocess.run([...])`, Node `execFile`/`spawn`, Go `exec.Command(prog, args...)`, Java `ProcessBuilder`).
- Hard-code the program; validate arguments against an allowlist.
- Replace `eval` with `json.loads`/`JSON.parse`, `ast.literal_eval`, or a dispatch table.

```python
subprocess.run(["convert", src, "-resize", "800x600", dst], check=True, timeout=60)
```
```js
execFile("git", ["log", "--oneline", "-n", String(limit)], callback);
```

**References:** CWE-78, CWE-95.
