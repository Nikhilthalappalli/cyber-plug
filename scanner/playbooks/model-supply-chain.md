# Load models without executing their code

**Why it matters.** Two common ways of loading a model execute code that ships with it:
- pickle-based weight files
- `trust_remote_code=True`

**Secure pattern**
- Prefer `safetensors`; otherwise use `torch.load(path, weights_only=True)`.
- Avoid `trust_remote_code`. If it is required, pin an audited commit with `revision="<commit-sha>"`.
- Download from trusted publishers, verify hashes, and scan model files in CI.

```python
model = AutoModel.from_pretrained("org/model", revision="<commit-sha>", use_safetensors=True)
```

**References:** OWASP LLM03:2025 Supply Chain.
