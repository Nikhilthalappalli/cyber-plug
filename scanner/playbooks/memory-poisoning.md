# Protect long-term memory and vector stores

**Why it matters.** Whatever is stored is retrieved into future conversations. One manipulated exchange or poisoned document can keep influencing the agent long after.

**Secure pattern**
- Store provenance with each memory (source, user, timestamp, trust level).
- Validate or summarize content before writing; never store raw tool/web output as "facts".
- Retrieve untrusted-origin memories into the data channel, never the system prompt.
- Partition memory per user/tenant, and support review and deletion.

```python
store.add_texts([summary], metadatas=[{"source": url, "trust": "untrusted", "user": user_id}])
```

**References:** OWASP LLM04:2025 Data and Model Poisoning, LLM08:2025 Vector and Embedding Weaknesses.
