# Deserialize only data formats, not objects

**Why it matters.** Pickle, Java native serialization, `yaml.load` with full loaders and `node-serialize` can construct objects or run code while loading.

**Fix**
- Use JSON (or another plain data format) and validate it with a schema (pydantic, zod).
- YAML: `yaml.safe_load`.
- If you must load pickles, only load ones you produced, and sign them with HMAC and verify the signature before loading.
- Java: an `ObjectInputFilter` allowlist, or avoid native serialization entirely.

```python
config = Config.model_validate(yaml.safe_load(text))
```

**References:** CWE-502.
